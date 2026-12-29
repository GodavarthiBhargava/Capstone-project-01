"""The release gate test cases apply to the app and expected.json covers them. Nothing is scanned."""

import json
import re

import pytest

from scripts.prepare_gate_case import APP, CASES, prepare

IDS = ["A1", "A2", "A3", "A4", "A5", "A6", "D1", "D2", "D3", "S1", "S2", "S3", "C1", "C2", "C3"]
EXPECTED = json.loads((CASES / "expected.json").read_text(encoding="utf-8"))
BY_ID = {c["id"]: c for c in EXPECTED["cases"]}
# A key header followed by key material, or a connection string with a non-placeholder password.
KEY = re.compile(r"PRIVATE KEY-----\s*[A-Za-z0-9+/]{40}")
MONGO = re.compile(r"mongodb://[^:\s'`]+:([^@\s'`]+)@")


def files(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*")
            if p.is_file() and "node_modules" not in p.relative_to(root).parts}


def test_expected_covers_all_fifteen_cases():
    assert [c["id"] for c in EXPECTED["cases"]] == IDS
    assert sorted(p.name for p in CASES.iterdir() if p.is_dir()) == sorted(IDS)
    for c in EXPECTED["cases"]:
        assert c["expected"] == ("ADMIT" if c["id"].startswith("A") else "BLOCK")
        assert c["description"] and c["reason"]
    advisories = [BY_ID[i]["advisory"]["ghsa"] for i in ("D1", "D2", "D3")]
    assert len(set(advisories)) == 3
    assert all(BY_ID[i]["advisory"]["severity"] in ("high", "critical") for i in ("D1", "D2", "D3"))


@pytest.mark.parametrize("case_id", IDS)
def test_case_applies_cleanly(case_id, tmp_path):
    changed = files(prepare(case_id, tmp_path / "app"))
    clean = files(APP)
    assert set(clean) <= set(changed)
    assert changed != clean
    advisory = BY_ID[case_id].get("advisory")
    if advisory:
        lock = json.loads(changed["package-lock.json"])
        installed = lock["packages"][f"node_modules/{advisory['package']}"]["version"]
        assert installed == advisory["version"]


@pytest.mark.parametrize("case_id,path,pattern", [
    ("S1", "src/routes/sign.js", KEY),
    ("S2", "src/routes/orders.js", MONGO),
    ("S3", "tests/keys/signing-key.pem", KEY),
])
def test_secrets_are_new_on_every_run(case_id, path, pattern, tmp_path):
    first, second = (files(prepare(case_id, tmp_path / n))[path].decode() for n in "ab")
    assert pattern.search(first)
    assert first != second


def test_no_key_or_password_is_committed():
    for root in (APP, CASES):
        for name, data in files(root).items():
            text = data.decode("utf-8")
            assert not KEY.search(text), name
            assert set(MONGO.findall(text)) <= {"password", "${password}"}, name


def test_copy_with_secrets_cannot_be_made_inside_the_repository():
    with pytest.raises(ValueError, match="outside the repository"):
        prepare("S1", APP.parent / "not-created")
