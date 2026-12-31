from pathlib import Path

import pytest

from caseweaver.case import build
from caseweaver.cli import main
from caseweaver.events import EventError, load
from caseweaver.report import render

XML = (Path(__file__).parent.parent / "examples" / "synthetic-attack.xml").read_text(encoding="utf-8")


def test_related_steps_form_one_incident():
    (incident,) = build(load(XML))
    assert [f.rule.id for f in incident.findings] == [
        "office-shell", "encoded-powershell", "run-key", "schtasks-create"]
    assert "WINWORD" in incident.root


def test_benign_process_is_quiet():
    assert build([e for e in load(XML) if e.record == 5]) == []


@pytest.mark.parametrize("bad", ["", "<Events></Events>", "<Event", "plain text",
                                 '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>'])
def test_bad_or_hostile_input_is_rejected(bad):
    with pytest.raises(EventError):
        load(bad)


def test_report_escapes_event_text():
    hostile = XML.replace("demo.exe", "a|b &lt;img src=x&gt;")
    events = load(hostile)
    text = render(build(events), len(events))
    assert "<img" not in text and "a\\|b" in text


def test_exit_codes(tmp_path, capsys):
    path = tmp_path / "e.xml"
    path.write_text(XML, encoding="utf-16")
    assert main([str(path)]) == 1
    assert main([str(tmp_path / "missing.xml")]) == 2
    capsys.readouterr()
