"""The public copy: each visitor gets their own copy of the sample, and nothing can be uploaded."""

from fastapi.testclient import TestClient

from caseweaver.api import create_app

BASE = "https://caseweaver.vercel.app"


def visitor(app):
    return TestClient(app, base_url=BASE)


def test_visitor_lands_on_the_sample_and_decisions_stay_their_own(tmp_path):
    app = create_app(tmp_path, public=True)
    one, two = visitor(app), visitor(app)
    case = one.get("/api/cases").json()[0]["id"]
    two.get("/api/cases")
    assert one.post(f"/api/cases/{case}/decision", json={"status": "true_positive"}).status_code == 200
    assert one.get(f"/api/cases/{case}").json()["status"] == "true_positive"
    assert two.get(f"/api/cases/{case}").json()["status"] == "new"


def test_uploads_and_clearing_are_refused(tmp_path):
    client = visitor(create_app(tmp_path, public=True))
    assert client.post("/api/imports", files={"file": ("a.xml", b"<Events/>")}).status_code == 403
    assert client.delete("/api/imports").status_code == 403
    cross = client.post("/api/demo", headers={"origin": "https://evil.example"})
    assert cross.status_code == 403


def test_a_made_up_cookie_cannot_name_a_file(tmp_path):
    inside = tmp_path / "dbs"
    client = visitor(create_app(inside, public=True))
    assert client.get("/api/cases", headers={"cookie": "cw=../../escape"}).status_code == 200
    assert not list(tmp_path.glob("escape*")) and all(p.parent == inside for p in inside.iterdir())
