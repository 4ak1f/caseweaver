from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from caseweaver.api import DEMO, create_app
from caseweaver.case import build
from caseweaver.cli import main
from caseweaver.detect import bundled
from caseweaver.events import EventError, load
from caseweaver.sigma import Unsupported, compile_rule

RAW = DEMO.read_bytes()


def hit(detection, **fields):
    rule = compile_rule({"title": "t", "detection": detection})
    return rule.test({k: v.lower() for k, v in fields.items()}, fields)


@pytest.mark.parametrize("key, value, text, expected", [
    ("Image|contains", "\\", "C:\\a.exe", True),
    ("Image|startswith", "C:\\Windows\\", "c:\\windows\\x.exe", True),
    ("Image|endswith", "\\cmd.exe", "C:\\Windows\\cmd.exe", True),
    ("Image", "*\\temp\\\\*.exe", "C:\\Temp\\a.exe", True),
    ("Image", "a\\*b", "a*b", True),
    ("Image", "a\\*b", "axxb", False),
    ("Image|contains|all", ["one", "two"], "two and one", True),
    ("Image|contains|all", ["one", "two"], "only one", False),
    ("Image|windash|contains", " -enc ", "ps /enc abc", True),
    ("Image|re", "^a+$", "aaa", True),
    ("Image|cased", "ABC", "abc", False),
    ("Image|base64offset|contains", "http://", "eGh0dHA6Ly9ldmls", True),
])
def test_sigma_values(key, value, text, expected):
    assert hit({"s": {key: value}, "condition": "s"}, Image=text) is expected


def test_sigma_conditions():
    detection = {"sel_a": {"A": "1"}, "sel_b": {"B": "2"}, "filter": {"C": "3"},
                 "condition": "1 of sel_* and not filter"}
    assert hit(detection, A="1")
    assert not hit(detection, A="1", C="3")
    assert not hit(detection, D="4")
    assert hit({"x": {"A": None}, "condition": "x"}, B="2")


def test_unsupported_rules_are_refused_not_half_applied():
    with pytest.raises(Unsupported):
        compile_rule({"title": "t", "detection": {"s": {"A|expand": "%x%"}, "condition": "s"}})


def test_the_sample_intrusion_is_one_case_through_the_chain():
    events = load(RAW)
    case, *_ = build(events, bundled().match(events))
    assert {"execution", "persistence", "credential-access", "discovery"} <= set(case.tactics)
    images = " ".join(p.image for p in case.processes)
    assert "WINWORD" in images and "rundll32" in images and "notepad" not in images


@pytest.mark.parametrize("bad", [b"", b"<Events></Events>", b"<Event", b"plain text", b"ElfFile\x00junk",
                                 b"{not json", b"\x80\x81",
                                 b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>'])
def test_bad_or_hostile_input_is_rejected(bad):
    with pytest.raises(EventError):
        load(bad)


def test_casework_through_the_api(tmp_path: Path):
    client = TestClient(create_app(tmp_path / "c.db"))
    assert client.post("/api/demo").status_code == 200
    first = client.get("/api/cases").json()[0]
    url = f"/api/cases/{first['id']}"
    assert client.post(f"{url}/decision", json={"status": "true_positive", "note": "a|b <img>"}).is_success
    client.post("/api/demo")  # the same evidence again keeps the decision
    case = client.get(url).json()
    assert case["status"] == "true_positive" and case["history"][0]["note"] == "a|b <img>"
    report = client.get(f"{url}/report.md").text
    assert "a\\|b &lt;img&gt;" in report

    finding = case["findings"][0]
    client.post("/api/mutes", json={"rule": finding["rule"], "title": finding["title"]})
    after = client.get(url).json()
    assert finding["rule"] not in {f["rule"] for f in after["findings"]} and after["score"] < case["score"]
    client.delete(f"/api/mutes/{client.get('/api/mutes').json()[0]['id']}")
    assert client.get(url).json()["score"] == case["score"]


def test_other_sites_and_bad_files_are_refused(tmp_path: Path):
    client = TestClient(create_app(tmp_path / "c.db"))
    assert client.post("/api/demo", headers={"origin": "https://evil.example"}).status_code == 403
    assert client.get("/api/cases", headers={"host": "evil.example"}).status_code == 400
    assert client.post("/api/imports", files={"file": ("x.evtx", b"nonsense")}).status_code == 422
    assert client.get("/api/cases/none").status_code == 404
    assert client.post("/api/cases/none/decision", json={"status": "new"}).status_code == 404


def test_command_line_exit_codes(tmp_path: Path, capsys):
    assert main(["scan", str(DEMO), "-o", str(tmp_path / "r.md")]) == 1
    assert main(["scan", str(tmp_path / "missing.xml")]) == 2
    capsys.readouterr()
