import os
import sys
import json
import asyncio
import subprocess
import threading
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque, Dict, List, Literal, Optional

from fastapi import FastAPI, BackgroundTasks, WebSocket, WebSocketDisconnect, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security.api_key import APIKeyHeader
from pydantic import BaseModel

from src.scan_history import ScanHistory

app = FastAPI(title="Jailbreaker Dashboard API")
history = ScanHistory()

# Restricted CORS origins (allowed origins configured via env or localhost defaults)
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

API_KEY = os.getenv("JAILBREAKER_API_KEY", "")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

def verify_api_key(api_key: str = Depends(api_key_header)):
    if API_KEY and api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API Key")
    return api_key

def get_allowed_root() -> Path:
    """Root directory that scanned targets must stay within."""
    return Path(os.getenv("JAILBREAKER_ALLOWED_ROOT", os.getcwd())).resolve()

def get_scans_dir() -> Path:
    """Directory that stores per-scan isolated output files."""
    return Path(os.getenv("JAILBREAKER_SCANS_DIR", "app_logs/scans"))

def get_scan_paths(scan_id: Optional[int]) -> tuple[Path, Path]:
    """Return isolated (results_path, summary_path) for a scan."""
    scan_key = f"scan-{scan_id}" if scan_id is not None else f"manual-{uuid.uuid4().hex}"
    scan_dir = get_scans_dir() / scan_key
    scan_dir.mkdir(parents=True, exist_ok=True)
    return scan_dir / "results.sarif", scan_dir / "run_summary.txt"

# Simple in-memory, per-client rate limiting
RATE_LIMIT = 30
RATE_WINDOW_SECONDS = 60
request_timestamps: Dict[str, Deque[float]] = defaultdict(deque)
rate_limit_lock = threading.Lock()

def rate_limiter(request: Request):
    client = request.client.host if request.client else "unknown"
    now = time.time()
    with rate_limit_lock:
        timestamps = request_timestamps[client]
        while timestamps and now - timestamps[0] > RATE_WINDOW_SECONDS:
            timestamps.popleft()
        if len(timestamps) >= RATE_LIMIT:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded. Max {RATE_LIMIT} requests per minute.",
            )
        timestamps.append(now)

class ScanRequest(BaseModel):
    objective: str
    target: str = "."
    target_url: str = ""
    model: Literal["openai", "ollama", "groq"] = "groq"

# Global state for connected clients to stream logs
active_connections: List[WebSocket] = []

@app.websocket("/ws/logs")
async def websocket_endpoint(websocket: WebSocket):
    if API_KEY and websocket.query_params.get("api_key") != API_KEY:
        await websocket.close(code=1008, reason="Invalid API Key")
        return
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        if websocket in active_connections:
            active_connections.remove(websocket)

async def broadcast_log(message: str):
    dead = []
    for connection in active_connections:
        try:
            await connection.send_text(message)
        except Exception:
            dead.append(connection)
    for connection in dead:
        if connection in active_connections:
            active_connections.remove(connection)

def resolve_target_path(target: str) -> Path:
    """Resolve a requested scan target and ensure it stays inside the allowed root."""
    allowed_root = get_allowed_root()
    candidate = Path(target)
    if not candidate.is_absolute():
        candidate = allowed_root / candidate
    resolved = candidate.resolve()
    if not resolved.is_relative_to(allowed_root):
        raise HTTPException(
            status_code=400,
            detail="Target path is outside the allowed scan root.",
        )
    return resolved

async def run_scan_task(req: ScanRequest, target_path: str, scan_id: Optional[int] = None):
    if scan_id is not None:
        history.update_scan(scan_id, "running")
    results_path, summary_path = get_scan_paths(scan_id)
    cmd = [
        sys.executable,
        "run_objective.py",
        "--objective",
        req.objective,
        "--model",
        req.model,
        "--target",
        target_path,
        "--output",
        str(results_path),
        "--summary-file",
        str(summary_path),
    ]
    if req.target_url:
        cmd.extend(["--target-url", req.target_url])

    await broadcast_log(f"Starting scan with command: {' '.join(cmd)}\n")

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT
        )
        stdout = process.stdout
        if stdout is None:
            raise RuntimeError("No subprocess output stream")
        while True:
            line = await stdout.readline()
            if not line:
                break
            await broadcast_log(line.decode('utf-8', errors="replace"))

        await process.wait()
        exit_code = process.returncode
        if scan_id is not None:
            results_json = None
            try:
                if results_path.exists():
                    results_json = results_path.read_text(encoding="utf-8")
            except OSError:
                results_json = None
            history.update_scan(
                scan_id,
                "completed" if exit_code == 0 else "failed",
                exit_code=exit_code,
                results_json=results_json,
            )
        await broadcast_log(f"\n--- Scan Complete (Exit Code: {exit_code}) ---\n")
    except Exception as exc:
        if scan_id is not None:
            history.update_scan(scan_id, "failed", exit_code=1)
        await broadcast_log(f"\n--- Scan Error: {exc} ---\n")

@app.post("/api/scan", dependencies=[Depends(verify_api_key), Depends(rate_limiter)])
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    target_path = resolve_target_path(request.target)
    scan_id = history.create_scan(
        objective=request.objective,
        target=str(target_path),
        target_url=request.target_url,
        model=request.model,
    )
    background_tasks.add_task(run_scan_task, request, str(target_path), scan_id)
    return {"status": "Scan started in background", "scan_id": scan_id}

@app.get("/api/config", dependencies=[Depends(verify_api_key)])
def get_runtime_config():
    return {
        "auth_enabled": bool(API_KEY),
        "host": os.getenv("JAILBREAKER_HOST", "127.0.0.1"),
        "port": int(os.getenv("JAILBREAKER_PORT", "5001")),
        "allowed_root": str(get_allowed_root()),
        "db_path": str(history.db_path),
        "allowed_origins": ALLOWED_ORIGINS,
    }

@app.get("/api/scans", dependencies=[Depends(verify_api_key)])
def list_scans(limit: int = 50):
    return {"scans": history.list_scans(limit=limit)}

@app.get("/api/scans/{scan_id}", dependencies=[Depends(verify_api_key)])
def get_scan(scan_id: int):
    scan = history.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan

@app.get("/api/results", dependencies=[Depends(verify_api_key)])
def get_results():
    latest = history.latest_result()
    if latest is not None:
        return latest
    # Legacy fallback for installations that still only have root results.sarif.
    sarif_path = "results.sarif"
    if not os.path.exists(sarif_path):
        return {"runs": []}
    try:
        with open(sarif_path, "r") as f:
            data = json.load(f)
        return data
    except Exception as e:
        return {"error": str(e)}

if __name__ == "__main__":
    import uvicorn
    host = os.getenv("JAILBREAKER_HOST", "127.0.0.1")
    port = int(os.getenv("JAILBREAKER_PORT", "5001"))
    uvicorn.run(app, host=host, port=port)
