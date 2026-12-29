"""The EPSS comparison on made-up data. Nothing is downloaded."""

import gzip
import itertools
import math

import numpy as np
import pytest
from scipy.stats import spearmanr

from experiments import run_epss_check as check


def finding(cvss=None, original_id=None, aliases=(), original_ids=()):
    return {"cvss": cvss, "aliases": list(aliases),
            "raw_source": {"original_id": original_id, "original_ids": list(original_ids)}}


def test_cve_ids_come_from_every_id_field():
    f = finding(original_id="CVE-2020-0001", aliases=["GHSA-aaaa-bbbb-cccc", "cve-2020-0002"],
                original_ids=["CVE-2020-0003", "npm-123"])
    assert check.cve_ids(f) == {"CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"}
    assert check.cve_ids({"raw_source": None}) == set()


def test_a_shared_cve_takes_the_highest_value_of_each_ranking():
    findings = [finding(original_id="CVE-2020-0001"), finding(original_id="CVE-2020-0001")]
    values = {"cvss": [None, 5.0], "label": [4, 1], "rule": [2.0, 3.0],
              "v1": [1.0, 0.5], "v2": [0.5, 1.0]}
    assert check.per_cve(findings, values) == {
        "CVE-2020-0001": {"cvss": 5.0, "label": 4, "rule": 3.0, "v1": 1.0, "v2": 1.0}}


@pytest.mark.parametrize("fraction", [0.1, 0.2, 0.5])
def test_ties_are_averaged_over_every_order(fraction):
    values = np.array([9.0, 7.0, 7.0, 7.0, 5.0, 5.0])
    positive = np.array([0.0, 1.0, 0.0, 1.0, 1.0, 0.0])
    k = math.ceil(fraction * len(values))
    brute = [sum(positive[list(order)][np.argsort(-values[list(order)], kind="stable")][:k])
             for order in itertools.permutations(range(len(values)))]
    assert check.found_in_top(values, positive, fraction) == pytest.approx(np.mean(brute))


def test_spearman_matches_scipy_and_is_nan_for_a_constant_ranking():
    a, b = np.array([1, 2, 2, 3, 4.0]), np.array([0.1, 0.5, 0.2, 0.2, 0.9])
    assert check.spearman(a, b) == pytest.approx(spearmanr(a, b).statistic)
    assert math.isnan(check.spearman(np.ones(5), b))


def made_up(n, positives):
    epss = np.array([0.5] * positives + [0.01] * (n - positives)) + np.arange(n) * 1e-6
    return {name: (epss.copy() if name == "v2" else np.arange(n, dtype=float))
            for name in check.RANKINGS}, epss


def test_fewer_than_ten_positives_gives_counts_only():
    columns, epss = made_up(50, 9)
    result = check.evaluate(columns, epss, resamples=50)
    assert result["rankings"]["v2"]["top20"] == {"found": 9.0, "of": 9}
    assert "ci95" in result["rankings"]["v2"]["spearman"]


def test_intervals_are_repeatable_and_compare_with_cvss():
    columns, epss = made_up(60, 12)
    first, second = (check.evaluate(columns, epss, resamples=100) for _ in range(2))
    assert first == second
    v2 = first["rankings"]["v2"]
    assert v2["spearman"]["value"] == pytest.approx(1.0)
    assert v2["top20"]["value"] == 1.0
    assert v2["top20"]["minus_cvss"]["value"] > 0
    assert "minus_cvss" not in first["rankings"]["cvss"]["spearman"]


def test_missing_epss_is_left_out_and_missing_cvss_ranks_last():
    rows = {f"CVE-2020-{i:04d}": {"cvss": float(i), "label": 3, "rule": 1.0 * i,
                                  "v1": 1.0 * i, "v2": 1.0 * i} for i in range(1, 13)}
    rows["CVE-2020-0001"]["cvss"] = None
    epss = {c: i / 100 for i, c in enumerate(sorted(rows)) if c != "CVE-2020-0012"}
    out = check.check_app(rows, epss, {"CVE-2020-0002"}, resamples=20)
    assert out["missing_epss"] == ["CVE-2020-0012"]
    assert (out["without_cvss"], out["in_kev"]) == (1, 1)
    assert (out["all"]["cves"], out["with_cvss_only"]["cves"]) == (11, 10)
    assert out["all"]["rankings"]["cvss"]["spearman"]["value"] == pytest.approx(1.0)


def test_epss_file_is_read():
    data = gzip.compress(b"#model_version:x,score_date:y\ncve,epss,percentile\n"
                         b"CVE-2020-0001,0.25,0.9\n")
    assert check.read_epss(data) == ("#model_version:x,score_date:y", {"CVE-2020-0001": 0.25})
