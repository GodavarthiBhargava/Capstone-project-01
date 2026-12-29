"""The trained threat value on made-up data. Nothing is downloaded and no real data is read."""

import itertools
import math

import numpy as np
import pytest

from ai_risk_engine import train_threat_model as threat
from experiments import run_threat_model as run

FORBIDDEN = {
    "cisaExploitAdd": "2024-01-01", "cisaActionDue": "2024-01-22",
    "cisaRequiredAction": "Apply updates", "cisaVulnerabilityName": "Widget KEV",
    "references": [{"url": "https://x/exploit", "tags": ["Exploit"]}],
    "lastModified": "2026-01-01T00:00:00", "ssvc": "active", "epss": 0.99,
}


def item(**extra):
    return {
        "id": "CVE-2022-0001", "published": "2022-03-01T00:00:00.000", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "es", "value": "no"},
                         {"lang": "en", "value": "A flaw in Widget allows code execution."}],
        "metrics": {"cvssMetricV31": [
            {"source": threat.CISA_SOURCE,
             "cvssData": {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N"}},
            {"source": threat.NVD_SOURCE,
             "cvssData": {"baseScore": 7.0, "vectorString": "CVSS:3.1/AV:N"}},
            {"source": "vendor@x",
             "cvssData": {"baseScore": 6.5, "vectorString": "CVSS:3.1/AV:L/AC:L"}}]},
        "weaknesses": [
            {"source": "vendor@x", "description": [{"value": "CWE-79"}]},
            {"source": threat.NVD_SOURCE, "description": [{"value": "NVD-CWE-noinfo"}]},
            {"source": threat.CISA_SOURCE, "description": [{"value": "CWE-78"}]}],
        **extra,
    }


def test_forbidden_fields_never_reach_the_record():
    record = threat.slim_record(item(**FORBIDDEN))
    assert record == threat.slim_record(item())
    assert set(record) == threat.RECORD_FIELDS
    assert record["cwes"] == ["CWE-79"]
    assert record["cvss"] == {"score": 6.5, "vector": "CVSS:3.1/AV:L/AC:L"}


def test_rejected_cves_are_removed():
    assert threat.slim_record(item(vulnStatus="Rejected")) is None
    assert threat.slim_record(
        item(descriptions=[{"lang": "en", "value": "Rejected reason: duplicate"}])) is None


@pytest.mark.parametrize("sentence", [
    "This flaw is being exploited in the wild.", "It has been actively exploited.",
    "CISA added it to a list.", "Google is aware that an exploit for it was exploited.",
    "A zero-day used against users.", "Exploitation has been observed by the vendor.",
    "Listed as a known exploited vulnerability.", "It was exploited in 2023.",
])
def test_sentences_about_exploitation_are_removed(sentence):
    text = f"A buffer overflow in Widget. {sentence} Update to 2.0."
    assert threat.clean_description(text) == "A buffer overflow in Widget. Update to 2.0."


@pytest.mark.parametrize("sentence", [
    "It can be exploited remotely.", "The exploit has been disclosed to the public.",
    "Successful exploitation requires user interaction.",
])
def test_sentences_that_only_say_it_is_possible_stay(sentence):
    assert threat.clean_description(sentence) == sentence


def test_splits_do_not_overlap_and_leave_2024_out():
    assert threat.split_of("2021-10-31") is None
    assert threat.split_of("2021-11-01") == "train"
    assert threat.split_of("2023-06-30") == "train"
    assert threat.split_of("2023-07-01") == "validation"
    assert threat.split_of("2024-06-01") is None
    assert threat.split_of("2025-12-29") == "test"
    assert threat.split_of("2025-12-30") is None
    spans = sorted(threat.SPLITS.values())
    assert all(a[1] < b[0] for a, b in zip(spans, spans[1:]))


def test_target_is_kev_within_a_year_of_publication():
    record = {"id": "c", "published": "2022-01-01"}
    assert threat.target(record, {"c": "2023-01-01"}) == 1
    assert threat.target(record, {"c": "2023-01-02"}) == 0
    assert threat.target(record, {"c": "2021-12-01"}) == 1
    assert threat.target(record, {}) == 0


def test_cvss_parts_are_harmonised_and_a_missing_score_is_not_filled():
    assert threat.cvss_tokens({"cvss": None}) == ["score=missing"]
    v2 = threat.cvss_tokens({"cvss": {"score": 2.1, "vector": "AV:L/AC:L/Au:N/C:P/I:C/A:N"}})
    assert {"score>=2", "C=L", "I=H", "A=N", "Au=N"} <= set(v2) and "score>=3" not in v2
    v4 = threat.cvss_tokens({"cvss": {"score": 9.0,
                                      "vector": "CVSS:4.0/AV:N/UI:P/VC:H/VI:L/VA:N"}})
    assert {"C=H", "I=L", "A=N", "UI=R"} <= set(v4)


def brute_force(scores, y, fraction):
    ap, found = [], []
    k = math.ceil(fraction * len(y))
    for order in itertools.permutations(range(len(y))):
        order = sorted(order, key=lambda i: -scores[i])      # stable: ties keep this order
        hits, total = 0, 0.0
        for rank, i in enumerate(order, 1):
            if y[i]:
                hits += 1
                total += hits / rank
        ap.append(total / sum(y))
        found.append(sum(y[i] for i in order[:k]) / sum(y))
    return np.mean(ap), np.mean(found)


@pytest.mark.parametrize("fraction", [0.2, 0.5])
def test_ties_are_averaged_over_every_order(fraction):
    scores, y = [3, 2, 2, 2, 1, 1, 1], [0, 1, 0, 1, 1, 0, 0]
    ap, found = threat.Ranking(scores, y).measures(fractions=(fraction,))
    assert (ap, found) == pytest.approx(brute_force(scores, y, fraction))


def test_resample_weights_equal_repeating_the_rows():
    rng = np.random.default_rng(1)
    scores, y = rng.integers(0, 5, 40).astype(float), rng.integers(0, 2, 40)
    weights = np.bincount(rng.integers(0, 40, 40), minlength=40)
    repeated = threat.Ranking(np.repeat(scores, weights), np.repeat(y, weights)).measures()
    assert threat.Ranking(scores, y).measures(weights) == pytest.approx(repeated)


def test_comparison_is_paired_and_repeatable():
    y = np.array([1] * 10 + [0] * 90)
    scores = {"model": y + np.linspace(0, 0.1, 100), "cvss": np.zeros(100)}
    first, second = (run.compare(scores, y, ["cvss"], resamples=50) for _ in range(2))
    assert first == second
    assert first["rankings"]["model"]["average_precision"]["value"] == pytest.approx(1.0)
    assert run.verdict(first["model_minus"]["cvss"]["average_precision"]) == "yes"
    assert run.verdict({"ci95": [-0.1, 0.1]}) == "unclear"
    assert run.verdict({"ci95": [-0.2, -0.1]}) == "no"


def test_epss_file_is_the_first_monday_after_the_publication_day():
    assert str(run.epss_monday("2025-01-01")) == "2025-01-06"
    assert str(run.epss_monday("2025-01-05")) == "2025-01-06"
    assert str(run.epss_monday("2025-01-06")) == "2025-01-13"
    assert run.epss_monday("2025-12-29") == threat.WEEKS[-1]


def test_percentile_and_new_t_use_the_highest_cve():
    reference = np.array([0.1, 0.2, 0.2, 0.4])
    assert list(run.percentile(np.array([0.0, 0.2, 0.9]), reference)) == [0.0, 0.5, 1.0]
    findings = [
        {"aliases": ["CVE-2022-0001", "CVE-2022-0002"], "context": {"threat_intelligence": 0.5}},
        {"aliases": ["GHSA-aaaa-bbbb-cccc"], "context": {"threat_intelligence": 0.7}},
    ]
    new, changed = run.with_new_threat(findings, {"CVE-2022-0001": 0.1, "CVE-2022-0002": 0.9})
    assert changed == 1
    assert [f["context"]["threat_intelligence"] for f in new] == [0.9, 0.7]
    assert findings[0]["context"]["threat_intelligence"] == 0.5


def made_up_records(n):
    rng = np.random.default_rng(2)
    words = ["overflow", "injection", "widget", "parser", "login", "upload"]
    return [{"id": f"CVE-2022-{i:05d}", "published": "2022-01-01",
             "description": " ".join(rng.choice(words, 4)),
             "cvss": {"score": float(rng.integers(1, 10)), "vector": "CVSS:3.1/AV:N/AC:L"},
             "cwes": ["CWE-79"]} for i in range(n)]


def test_vocabulary_is_fitted_on_training_records_only():
    train, later = made_up_records(60), made_up_records(5)
    features = threat.Features({"max_features": 100, "ngram_range": [1, 1]})
    features.fit_transform(train)
    names = features.names()
    later[0]["description"], later[0]["cwes"] = "unseenword CISA", ["CWE-999"]
    assert features.transform(later).shape[1] == len(names)
    assert not any("unseenword" in n or n == "CWE-999" for n in names)
    assert threat.feature_checks(names) == {
        "columns_of_another_kind": [], "columns_naming_exploitation": []}


@pytest.mark.parametrize("setting", [
    {"kind": "logistic", "C": 1, "class_weight": None},
    {"kind": "forest", "min_samples_leaf": 5, "class_weight": None}])
def test_model_trains_and_predicts_probabilities(setting):
    train = made_up_records(80)
    y = np.array([int("injection" in r["description"]) for r in train])
    features, model = threat.fit(train, y, {"max_features": 100, "ngram_range": [1, 1]}, setting)
    p = threat.predict(features, model, train)
    assert ((p >= 0) & (p <= 1)).all()
    assert threat.average_precision(p, y) > y.mean()
