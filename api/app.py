"""
Source Analytics Engine — FastAPI Gateway

Endpoints:
  POST   /analyze              Submit a new analysis job
  GET    /jobs                 List recent jobs (optionally filter by repo)
  GET    /jobs/{job_id}        Get job status + metadata
  GET    /jobs/{job_id}/result Get full detailed result (only when completed)
  DELETE /jobs/{job_id}        Delete a job and all its results
  GET    /health               Liveness probe
  GET    /ready                Readiness probe (checks MySQL)
"""
import logging
import uuid
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, BackgroundTasks, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from api.database import (
    init_mysql, check_mysql,
    create_job, get_job, list_jobs, delete_job, get_result,
)
from api.worker import run_analysis

# ── Logging ────────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("sae.api")

# ── App ────────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="Source Analytics Engine",
    description=(
        "Analyze any public GitHub repository for code quality, "
        "time complexity, dependency vulnerabilities, and security issues."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],      # tighten in production
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Startup ────────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def on_startup():
    ok = init_mysql()
    if ok:
        log.info("MySQL connected and schema ready")
    else:
        log.warning("MySQL unavailable at startup — jobs will fail until DB is reachable")


# ── Request / Response Models ──────────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    repo: str = Field(
        ...,
        description="GitHub repository in owner/repo format",
        examples=["torvalds/linux"],
    )
    branch: Optional[str] = Field(
        None,
        description="Branch to analyze (defaults to the repo's default branch)",
    )
    features: list[str] = Field(
        default=["code", "complexity", "deps", "security"],
        description="Pillars to run: code | complexity | deps | security | all",
    )


class JobCreatedResponse(BaseModel):
    job_id: str
    repo: str
    branch: Optional[str]
    features: list[str]
    status: str
    created_at: str
    message: str


class JobStatusResponse(BaseModel):
    job_id: str
    repo: str
    branch: str
    features: list[str]
    status: str
    created_at: Optional[str]
    started_at: Optional[str]
    completed_at: Optional[str]
    error_message: Optional[str]


# ── Helpers ────────────────────────────────────────────────────────────────────

def _normalize_features(features: list[str]) -> list[str]:
    if "all" in features:
        return ["code", "complexity", "deps", "security"]
    return [f.lower().strip() for f in features]


def _job_to_status(row: dict) -> dict:
    def _str(v):
        return str(v) if v is not None else None
    return {
        "job_id":        row["id"],
        "repo":          row["repo"],
        "branch":        row["branch"],
        "features":      row["features"],
        "status":        row["status"],
        "created_at":    _str(row.get("created_at")),
        "started_at":    _str(row.get("started_at")),
        "completed_at":  _str(row.get("completed_at")),
        "error_message": row.get("error_message"),
    }


# ── Routes ─────────────────────────────────────────────────────────────────────

@app.post(
    "/analyze",
    summary="Submit an analysis job",
    response_description="Job accepted — poll GET /jobs/{job_id} for status",
    status_code=202,
)
async def submit_analysis(req: AnalyzeRequest, background_tasks: BackgroundTasks):
    """
    Submit a repository analysis job. Returns immediately with a `job_id`.
    The analysis runs in the background; poll `GET /jobs/{job_id}` to track
    progress, and fetch results with `GET /jobs/{job_id}/result` when completed.
    """
    # Validate repo format
    parts = req.repo.split("/")
    if len(parts) != 2 or not all(parts):
        raise HTTPException(status_code=400, detail="repo must be in owner/repo format")

    features = _normalize_features(req.features)
    owner, repo_name = parts

    job_id = str(uuid.uuid4())

    # Persist job record
    try:
        create_job(job_id, req.repo, req.branch or "?", features)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {exc}")

    # Schedule background analysis
    background_tasks.add_task(
        run_analysis,
        job_id=job_id,
        owner=owner,
        repo=repo_name,
        branch=req.branch,
        features=features,
    )

    log.info("Job %s queued — %s features=%s", job_id, req.repo, features)

    return {
        "job_id":   job_id,
        "repo":     req.repo,
        "branch":   req.branch,
        "features": features,
        "status":   "queued",
        "created_at": str(datetime.utcnow()),
        "message":  f"Analysis queued. Poll GET /jobs/{job_id} to track progress.",
    }


@app.get(
    "/jobs",
    summary="List analysis jobs",
)
async def list_analysis_jobs(
    repo: Optional[str] = Query(None, description="Filter by owner/repo"),
    limit: int = Query(20, ge=1, le=100, description="Max results"),
):
    """
    Return recent jobs, newest first. Optionally filter by `?repo=owner/repo`.
    """
    try:
        rows = list_jobs(repo=repo, limit=limit)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {exc}")
    return [_job_to_status(r) for r in rows]


@app.get(
    "/jobs/{job_id}",
    summary="Get job status",
)
async def get_job_status(job_id: str):
    """
    Returns the current status of an analysis job:
    - `queued`    — waiting to start
    - `running`   — analysis in progress
    - `completed` — done; fetch results with GET /jobs/{job_id}/result
    - `failed`    — error occurred; see `error_message`
    """
    try:
        row = get_job(job_id)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {exc}")

    if row is None:
        raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")

    return _job_to_status(row)


@app.get(
    "/jobs/{job_id}/result",
    summary="Get full analysis result",
)
async def get_job_result(job_id: str):
    """
    Returns the complete structured analysis result for a completed job.
    Returns 404 if the job does not exist, 409 if still in progress.

    Result structure:
    ```json
    {
      "job_id": "...",
      "repo": "owner/repo",
      "branch": "main",
      "summary": { total_files, total_loc, avg_cc, ... },
      "files": [ { path, loc, cyclomatic_cc, maintainability, ... } ],
      "smells": [ { path, smell_type, line_number, detail } ],
      "inefficiencies": [ { path, inefficiency } ],
      "dependencies": { total, vulnerable, unused, packages: [...] },
      "vulnerabilities": [ { dep_name, cve_id, severity, summary } ],
      "security": { total_findings, attack_surface_score, findings: [...] }
    }
    ```
    """
    try:
        row = get_job(job_id)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {exc}")

    if row is None:
        raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")

    status = row["status"]
    if status == "queued":
        raise HTTPException(status_code=409, detail="Job is still queued — not started yet")
    if status == "running":
        raise HTTPException(status_code=409, detail="Analysis still in progress — check back soon")
    if status == "failed":
        raise HTTPException(
            status_code=422,
            detail=f"Job failed: {row.get('error_message', 'unknown error')}",
        )

    try:
        result = get_result(job_id)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {exc}")

    if result is None:
        raise HTTPException(status_code=404, detail="Result not found (may have been deleted)")

    return result


@app.delete(
    "/jobs/{job_id}",
    summary="Delete a job and its results",
    status_code=200,
)
async def delete_analysis_job(job_id: str):
    """Delete a job and all associated result rows (cascades in MySQL)."""
    try:
        deleted = delete_job(job_id)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {exc}")

    if not deleted:
        raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")

    return {"deleted": True, "job_id": job_id}


# ── Health probes ──────────────────────────────────────────────────────────────

@app.get("/health", summary="Liveness probe", tags=["ops"])
async def health():
    """Always returns 200 if the process is alive."""
    return {"status": "ok", "version": "1.0.0"}


@app.get("/ready", summary="Readiness probe", tags=["ops"])
async def ready():
    """
    Returns 200 only when MySQL is reachable.
    Kubernetes will withhold traffic until this returns 200.
    """
    mysql_ok = check_mysql()
    if not mysql_ok:
        return JSONResponse(
            status_code=503,
            content={"status": "not ready", "mysql": "unreachable"},
        )
    return {"status": "ready", "mysql": "ok"}
