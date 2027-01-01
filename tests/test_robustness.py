"""Awkward, damaged and unusual exports. Each case here was a failure on, or a shape taken from, a real file."""

import gzip
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from caseweaver.api import create_app
from caseweaver.events import EventError, load

RECORD = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "H1",
          "Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all",
          "UtcTime": "2026-01-02 03:04:05.000"}
XML = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4688</EventID>"
       "<TimeCreated SystemTime='2026-01-02T03:04:05Z'/><EventRecordID>{n}</EventRecordID>"
       "<Channel>Security</Channel><Computer>H1</Computer></System><EventData>"
       "<Data Name='NewProcessName'>C:\\a{n}.exe</Data><Data Name='CommandLine'>{line}</Data></EventData></Event>")


def xml(n=1, line="a.exe"):
    return XML.format(n=n, line=line)


def check(event, event_id=1):
    assert (event.event_id, event.host, event.channel) == (event_id, "H1", "Microsoft-Windows-Sysmon/Operational")
    assert event.get("CommandLine") == "whoami /all"
    assert event.time.startswith("2026-01-02 03:04:05")


def test_winlogbeat_records_in_the_elastic_shape():
    doc = {"@timestamp": "2026-01-02T03:04:05.000Z", "winlog": {
        "channel": "Microsoft-Windows-Sysmon/Operational", "computer_name": "H1", "event_id": "1",
        "record_id": 7, "provider_name": "Microsoft-Windows-Sysmon",
        "event_data": {"CommandLine": "whoami /all", "Image": "C:\\Windows\\System32\\whoami.exe"}}}
    for shape in (doc, {"_index": "winlogbeat-1", "_source": doc}):
        (event,) = load(json.dumps(shape).encode())
        check(event)
        assert (event.record, event.get("Provider_Name")) == (7, "Microsoft-Windows-Sysmon")


def test_older_winlogbeat_records():
    doc = {"event_id": 1, "log_name": "Microsoft-Windows-Sysmon/Operational", "computer_name": "H1",
           "record_number": "7", "@timestamp": "2026-01-02T03:04:05.000Z",
           "event_data": {"CommandLine": "whoami /all"}}
    (event,) = load(json.dumps(doc).encode())
    check(event)
    assert event.record == 7


@pytest.mark.parametrize("raw", [
    json.dumps([RECORD, RECORD], indent=2),
    json.dumps(RECORD, indent=2),
    json.dumps(RECORD) + "\n" + json.dumps(RECORD),
], ids=["array", "pretty-printed", "lines"])
def test_json_however_it_is_laid_out(raw):
    events = load(raw.encode())
    check(events[0])
    assert not events.damaged


def test_a_cut_off_line_does_not_lose_the_others():
    events = load((json.dumps(RECORD) + "\n" + json.dumps(RECORD)[:40]).encode())
    assert len(events) == 1 and events.damaged


def test_a_cut_off_xml_export_keeps_the_complete_events():
    events = load(("<Events>" + xml(1) + xml(2) + xml(3)[:90]).encode())
    assert [e.record for e in events] == [1, 2] and events.damaged


def test_control_characters_in_a_command_line_do_not_lose_the_file():
    events = load((xml(1, "a\x01b") + xml(2, "c&#0;d")).encode())
    assert [e.get("CommandLine") for e in events] == ["ab", "cd"]


def test_xml_saved_in_the_windows_code_page():
    (event,) = load(xml(1, "C:\\Users\\Jos\xe9\\a.exe").encode("cp1252"))
    assert event.get("CommandLine") == "C:\\Users\\Jos\xe9\\a.exe"


@pytest.mark.parametrize("raw", [
    b'{"name": "app", "version": "1.0.0"}', b'[{"a": 1}]', b'{"eventName": "DescribeInstances"}', b"[]", b"[1, 2]",
], ids=["package.json", "array", "cloud-log", "empty-array", "numbers"])
def test_a_file_with_no_windows_events_is_refused_not_reported_clean(raw):
    with pytest.raises(EventError):
        load(raw)


def _zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_compressed_exports():
    line = json.dumps(RECORD).encode()
    check(load(gzip.compress(line))[0])
    check(load(_zip({"log.json": line}))[0])
    # macOS adds a hidden companion for every file it zips.
    check(load(_zip({"log.json": line, "__MACOSX/._log.json": b"\x00\x05junk"}))[0])


def test_a_zip_of_several_logs_says_so():
    with pytest.raises(EventError, match="2 files"):
        load(_zip({"a.json": b"{}", "b.json": b"{}"}))


def test_a_compressed_bomb_is_refused():
    with pytest.raises(EventError, match="too large"):
        load(gzip.compress(b"\0" * (600 * 1024 * 1024), compresslevel=1))


def test_get_winevent_output_is_refused_with_the_command_that_works():
    doc = [{"Id": 4688, "LogName": "Security", "MachineName": "H1", "Properties": [{"Value": "x"}]}]
    with pytest.raises(EventError, match="wevtutil"):
        load(json.dumps(doc).encode())


def test_winlogbeats_rewrites_are_undone_so_rules_still_match():
    def record(channel, event_id, data):
        return json.dumps({"winlog": {"channel": channel, "event_id": event_id, "event_data": data}}).encode()

    (audit,) = load(record("Security", 4719, {"AuditPolicyChanges": "Success removed, Failure added"}))
    assert audit.get("AuditPolicyChanges") == "%%8448, %%8451"
    (shell,) = load(record("Windows PowerShell", 400, {"param1": "Available", "param2": "None",
                                                      "param3": "HostName=ServerRemoteHost"}))
    assert shell.get("Data") == "Available None HostName=ServerRemoteHost"


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(tmp_path / "t.db"), raise_server_exceptions=False)


def test_half_a_unicode_character_in_an_event_does_not_break_the_app(client):
    # JSON can carry a lone surrogate, which cannot be written to the database or sent back.
    raw = json.dumps(RECORD | {"Computer": "H\ud800"}).encode()
    assert client.post("/api/imports", files={"file": ("a.json", raw)}).status_code == 200
    (case,) = client.get("/api/cases").json()
    assert case["host"] == "H?"


@pytest.mark.parametrize("url, body", [
    ("/api/mutes", b'{"rule":"\\ud800"}'),
    ("/api/cases/x/decision", b'{"status":"new","note":"\\ud800"}'),
])
def test_half_a_unicode_character_in_a_request_is_not_a_server_error(client, url, body):
    assert client.post(url, content=body, headers={"content-type": "application/json"}).status_code < 500


def test_an_impossible_mute_id_is_not_a_server_error(client):
    assert client.delete("/api/mutes/99999999999999999999999").status_code == 422


def test_pretty_printed_records_one_after_another():
    # What evtx_dump writes with -o json: whole records back to back, each under a "Record N" line.
    doc = json.dumps(RECORD, indent=2)
    for raw in (f"{doc}\n{doc}\n", f"Record 1\n{doc}\nRecord 2\n{doc}\n"):
        events = load(raw.encode())
        assert len(events) == 2 and not events.damaged
    cut = load(f"{doc}\n{doc[:60]}".encode())
    assert len(cut) == 1 and cut.damaged
