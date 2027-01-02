"""Local web app. It binds to this machine and refuses requests made on behalf of other sites."""

import re
import uuid
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from pathlib import Path
from typing import Annotated, Any, Literal, cast
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, Response, UploadFile
from fastapi import Path as InPath
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AfterValidator, BaseModel, Field

from . import __version__
from .detect import bundled
from .events import EventError, sound
from .report import render
from .store import Store

MAX_BYTES = 100 * 1024 * 1024
LOCAL = {"127.0.0.1", "localhost", "::1", "testserver"}
STATIC = Path(__file__).parent / "static"
DEMO = Path(__file__).parent / "data" / "demo.xml"
RECORDINGS = "https://github.com/OTRF/Security-Datasets"
# id: (title, file, where it comes from, whether it was recorded from a real attack run)
SAMPLES = {
    "mshta-hta": ("An HTML application that runs PowerShell", "samples/mshta-hta.json.gz", RECORDINGS, True),
    "lsass-comsvcs": ("Stealing passwords from memory", "samples/lsass-comsvcs.json.gz", RECORDINGS, True),
    "sam-esentutl": ("Copying the password database", "samples/sam-esentutl.json.gz", RECORDINGS, True),
    "sample-intrusion": ("A whole intrusion, written for this demo", "demo.xml", "", False),
}


Text = Annotated[str, AfterValidator(sound)]


class Decision(BaseModel):
    status: Literal["new", "investigating", "true_positive", "false_positive"]
    note: Text = Field("", max_length=2000)


class Mute(BaseModel):
    rule: Text = Field(max_length=100)
    image: Text = Field("", max_length=500)
    title: Text = Field("", max_length=300)


class PerVisitor:
    """Stands in for the store: each request on the public copy works on that visitor's own database."""

    def __init__(self) -> None:
        self.current: ContextVar[Store] = ContextVar("store")

    def __getattr__(self, name: str) -> Any:
        return getattr(self.current.get(), name)


def create_app(db: Path | str, public: bool = False) -> FastAPI:
    """With public=True, db is a folder of per-visitor databases seeded with the sample."""
    app = FastAPI(title="CaseWeaver", version=__version__)
    if public:
        folder = Path(db)
        folder.mkdir(parents=True, exist_ok=True)
        visitors = PerVisitor()
        store = cast(Store, visitors)
    else:
        store = Store(db)

    @app.middleware("http")
    async def same_machine(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        # A page on another site could otherwise post to localhost, or rebind its name to 127.0.0.1.
        host = request.url.hostname or ""
        origin = request.headers.get("origin")
        if not public and host not in LOCAL:
            return JSONResponse({"detail": "unknown host"}, 400)
        if request.method != "GET" and origin and urlsplit(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "cross-site request refused"}, 403)
        visitor = request.cookies.get("cw", "")
        fresh = public and not re.fullmatch("[0-9a-f]{32}", visitor)
        if public and request.url.path.startswith("/api/"):
            if request.url.path == "/api/imports":
                return JSONResponse({"detail": "This online copy only opens its own sample logs. "
                                     "Install CaseWeaver to open your own logs; they stay on your computer."}, 403)
            visitor = uuid.uuid4().hex if fresh else visitor
            path = folder / f"{visitor}.db"
            new = not path.exists()
            mine = Store(path)
            if new:
                mine.add("sample-intrusion.xml", DEMO.read_bytes(), bundled())
            visitors.current.set(mine)
        response = await call_next(request)
        if fresh and request.url.path.startswith("/api/"):
            response.set_cookie("cw", visitor, max_age=86400, httponly=True, secure=True, samesite="lax")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, error: RequestValidationError) -> JSONResponse:
        # The usual reply repeats the input back, which fails if the input is not sound text.
        return JSONResponse({"detail": "; ".join(sound(str(e["msg"])) for e in error.errors())}, 422)

    def one(case_id: str) -> dict[str, Any]:
        found = store.cases(case_id)
        if not found:
            raise HTTPException(404, "no such case")
        return found[0]

    @app.get("/api/cases")
    def cases() -> list[dict[str, Any]]:
        keep = ("id", "title", "host", "severity", "score", "start", "status", "source")
        return [{k: c[k] for k in keep} | {"findings": len(c["findings"])} for c in store.cases()]

    @app.get("/api/cases/{case_id}")
    def case(case_id: str) -> dict[str, Any]:
        return one(case_id) | {"history": store.history(case_id)}

    @app.post("/api/cases/{case_id}/decision")
    def decide(case_id: str, decision: Decision) -> dict[str, bool]:
        if not store.decide(case_id, decision.status, decision.note):
            raise HTTPException(404, "no such case")
        return {"ok": True}

    @app.get("/api/cases/{case_id}/report.md")
    def report(case_id: str) -> PlainTextResponse:
        return PlainTextResponse(render(one(case_id), store.history(case_id)), media_type="text/markdown",
                                 headers={"Content-Disposition": f'attachment; filename="case-{case_id}.md"'})

    def analyse(name: str, raw: bytes) -> dict[str, Any]:
        try:
            return store.add(name, raw, bundled())
        except EventError as error:
            raise HTTPException(422, f"{name}: {error}") from error

    @app.post("/api/imports")
    def upload(file: UploadFile) -> dict[str, Any]:
        raw = file.file.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise HTTPException(413, "file is larger than 100 MB; export a shorter period")
        return analyse(sound(file.filename or "upload"), raw)

    def sample(sample_id: str) -> tuple[str, bytes]:
        if sample_id not in SAMPLES:
            raise HTTPException(404, "no such sample")
        path = DEMO.parent / SAMPLES[sample_id][1]
        return path.name.replace("demo", "sample-intrusion"), path.read_bytes()

    @app.get("/api/samples")
    def samples() -> list[dict[str, Any]]:
        return [{"id": key, "title": title, "source": source, "real": real}
                for key, (title, _, source, real) in SAMPLES.items()]

    @app.post("/api/samples/{sample_id}")
    def load_sample(sample_id: str) -> dict[str, Any]:
        return analyse(*sample(sample_id))

    @app.get("/api/samples/{sample_id}/file")
    def download_sample(sample_id: str) -> Response:
        name, raw = sample(sample_id)
        return Response(raw, media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/api/demo")
    def demo() -> dict[str, Any]:
        return analyse("sample-intrusion.xml", DEMO.read_bytes())

    @app.delete("/api/imports")
    def clear() -> dict[str, bool]:
        store.clear()
        return {"ok": True}

    @app.get("/api/mutes")
    def mutes() -> list[dict[str, Any]]:
        return store.mutes()

    @app.post("/api/mutes")
    def mute(body: Mute) -> dict[str, bool]:
        store.mute(body.rule, body.image, body.title)
        return {"ok": True}

    @app.delete("/api/mutes/{mute_id}")
    def unmute(mute_id: Annotated[int, InPath(ge=0, lt=2**63)]) -> dict[str, bool]:
        store.unmute(mute_id)
        return {"ok": True}

    if STATIC.exists():
        app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
    return app
