import json
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from psamt.db import list_scans, get_scan
from psamt.scanner import run_scan
from psamt.advisories import AdvisoryLookupError, search_nvd_candidates

BASE = Path(__file__).parent
app = FastAPI(title="PSAMT", version="0.1.0")
templates = Jinja2Templates(directory=str(BASE / "templates"))

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    scans = list_scans(10)
    latest = json.loads(scans[0]["payload"]) if scans else None
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "request": request,
            "scans": scans,
            "latest": latest,
        },
    )

@app.post("/api/scan")
def trigger_scan():
    return JSONResponse(run_scan(persist=True))

@app.get("/api/scans")
def scans_api():
    return list_scans(50)

@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: int):
    row = get_scan(scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    return json.loads(row["payload"])

@app.get("/api/advisories/nvd")
async def nvd_candidates(keyword: str = "PHP", limit: int = 20):
    try:
        return await search_nvd_candidates(keyword, limit)
    except AdvisoryLookupError as exc:
        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "code": "advisory_lookup_failed",
                    "message": str(exc),
                }
            },
        )

@app.get("/health")
def health():
    return {"status": "ok", "service": "psamt"}
