import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from caseweaver.api import DEMO, create_app
from caseweaver.case import build
from caseweaver.cli import main
from caseweaver.detect import SERVICES, RuleSet, bundled
from caseweaver.events import SYSMON, Event, EventError, load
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


def test_null_means_the_field_is_absent_not_empty():
    # Sigma tells an empty value ('') from a missing one (null). Treating them alike let a filter
    # hide a firewall rule added for any program, which Windows logs with an empty ApplicationPath.
    detection = {"x": {"A": "1"}, "gone": {"Path": None}, "condition": "x and not gone"}
    assert hit(detection, A="1", Path="")
    assert hit(detection, A="1", Path="-")
    assert not hit(detection, A="1")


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


@pytest.mark.parametrize("raw", [
    json.dumps({"Event": {"System": {"EventID": 1102, "Channel": "Security", "Computer": "H",
                                     "Provider": {"#attributes": {"Name": "Microsoft-Windows-Eventlog"}}},
                          "UserData": {"LogFileCleared": {"SubjectUserName": "a"}}}}),
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
    '<Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID><Channel>Security</Channel>'
    '<Computer>H</Computer></System><UserData><LogFileCleared><SubjectUserName>a</SubjectUserName>'
    '</LogFileCleared></UserData></Event>',
])
def test_rules_that_check_the_provider_can_match(raw: str) -> None:
    events = load(raw.encode())
    assert events[0].data["SubjectUserName"] == "a"
    assert "Security Eventlog Cleared" in {f.rule.title for f in bundled().match(events)}


def test_every_event_channel_the_rules_use_is_wired_up() -> None:
    wanted = {service for category, service in bundled().by_source if service}
    assert wanted - set(SERVICES.values()) == set()


def test_field_names_with_spaces_still_match() -> None:
    line = json.dumps({"EventID": 5007, "Channel": "Microsoft-Windows-Windows Defender/Operational",
                       "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\x"})
    assert "Windows Defender Exclusions Added" in {f.rule.title for f in bundled().match(load(line.encode()))}


@pytest.mark.parametrize("detection, needs", [
    ({"s": {"Image|endswith": "\\CMD.exe"}, "condition": "s"}, {"\\cmd.exe"}),
    ({"s": {"Image|endswith": ["\\a.exe", "\\b.exe"]}, "condition": "s"}, {"\\a.exe", "\\b.exe"}),
    ({"s": {"A": "x", "B|contains": "longer-word"}, "condition": "s"}, {"longer-word"}),
    ({"s": {"A|contains|all": ["ab", "abcdef"]}, "condition": "s"}, {"abcdef"}),
    ({"a": {"A": "one"}, "b": {"B": "two"}, "condition": "a or b"}, {"one", "two"}),
    ({"a": {"A": "one"}, "b": {"B": "two"}, "condition": "a and not b"}, {"one"}),
    ({"s": {"A": "ab*cdefg?h"}, "condition": "s"}, {"cdefg"}),
    # Nothing is certain to be in the event, so these rules are always evaluated.
    ({"a": {"A": "one"}, "b": {"B|re": "x+"}, "condition": "a or b"}, None),
    ({"a": {"A": None}, "condition": "a"}, None),
    ({"a": {"A": "*"}, "condition": "a"}, None),
    ({"a": {"A": "one"}, "condition": "not a"}, None),
])
def test_a_rule_knows_which_text_an_event_must_contain(detection, needs):
    assert compile_rule({"title": "t", "detection": detection}).needs == (None if needs is None else frozenset(needs))


def test_only_rules_whose_text_is_present_are_tried():
    rules = RuleSet([{"title": name, "logsource": {"category": "process_creation"},
                      "detection": {"s": {"CommandLine|contains": name}, "condition": "s"}}
                     for name in ("mimikatz", "whoami", "certutil")])
    event = Event(1, 1, "2026-01-01 00:00:00", "H", SYSMON, {"CommandLine": "whoami /all"})
    assert [r.title for r in rules.candidates(("process_creation", ""), event)] == ["whoami"]
    assert [f.rule.title for f in rules.match([event])] == ["whoami"]


def test_yamato_rules_catch_what_sigma_alone_does_not():
    hidden = Event(1, 4720, "2026-01-01 00:00:00", "dc", "Security",
                   {"TargetUserName": "helper$", "SubjectUserName": "x"})
    assert "Hidden User Account Created" in {f.rule.title for f in bundled().match([hidden])}


def test_rules_noisy_on_clean_machines_are_left_out_and_every_rule_can_be_reached():
    rules = [r for group in bundled().by_source.values() for r in group]
    titles = {r.title for r in rules}
    assert not titles & {"Raw Access Read", "Process Ran With High Privilege", "Proc Injection",
                         "Possible Hidden Service Created"}
    assert not [k for k in bundled().by_source if k[0] and k[1]]


def test_a_rule_that_names_no_log_is_tried_on_every_log():
    # Sigma's "Mimikatz Use" is written for any Windows log. It was loaded but never tried.
    seen = Event(1, 7, "2026-01-01 00:00:00", "pc", "Some Product/Operational", {"Data": "sekurlsa::logonpasswords"})
    assert "Mimikatz Use" in {f.rule.title for f in bundled().match([seen])}


@pytest.mark.parametrize("public", [False, True])
def test_real_recordings_can_be_loaded_and_downloaded(tmp_path: Path, public: bool):
    client = TestClient(create_app(tmp_path / "data", public=public), base_url="http://testserver")
    offered = client.get("/api/samples").json()
    assert len(offered) >= 4 and all(s["source"].startswith("http") for s in offered if s["real"])
    for sample in offered:
        loaded = client.post(f"/api/samples/{sample['id']}")
        assert loaded.status_code == 200 and loaded.json()["cases"] >= 1, sample["id"]
        download = client.get(f"/api/samples/{sample['id']}/file")
        assert "attachment" in download.headers["content-disposition"]
        assert len(load(download.content)) == loaded.json()["events"]
    assert client.get("/api/samples/..%2Fdemo.xml/file").status_code == 404
    assert client.post("/api/samples/nothing").status_code == 404
