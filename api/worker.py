"""
Background worker — runs AnalyzerRunner in a thread pool and
writes the full result to MySQL.
"""
import logging
import asyncio
from typing import Optional

log = logging.getLogger(__name__)


async def run_analysis(
    job_id: str,
    owner: str,
    repo: str,
    branch: Optional[str],
    features: list[str],
) -> None:
    """
    Async wrapper: runs the synchronous AnalyzerRunner in a thread-pool
    executor so it doesn't block the FastAPI event loop.

    Flow:
        queued → running → (analysis) → completed  |  failed
    """
    from api.database import set_job_running, set_job_failed, set_job_completed, store_results

    set_job_running(job_id)
    log.info("[job:%s] Started — %s/%s @ %s  features=%s", job_id, owner, repo, branch, features)

    try:
        result = await asyncio.to_thread(
            _sync_analyze, owner, repo, branch, features
        )
        # Store every table in MySQL
        store_results(job_id, f"{owner}/{repo}", result["branch"], result["data"])
        set_job_completed(job_id)
        log.info("[job:%s] Completed — %s/%s", job_id, owner, repo)

    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {exc}"
        log.exception("[job:%s] FAILED — %s", job_id, error_msg)
        set_job_failed(job_id, error_msg)


def _sync_analyze(owner: str, repo: str, branch: Optional[str], features: list[str]) -> dict:
    """
    Runs in a thread-pool thread (not the event loop).
    Returns {"branch": str, "data": <runner result dict>}
    """
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

    from GitEye.database import init_db
    from Analyzer.runner import AnalyzerRunner

    init_db()
    runner = AnalyzerRunner(owner, repo, branch, eager=True, features=features)
    data = runner.run()

    return {"branch": runner.branch, "data": data}
