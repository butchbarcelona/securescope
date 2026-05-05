import sys
import os

# Make backend/scanner importable from Vercel's serverless context
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

import asyncio
import json
import re
from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, field_validator

from scanner.orchestrator import run_scan

app = FastAPI(title="Security Scanner API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

URL_RE = re.compile(
    r'^(https?://)?'
    r'(([a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,})'
    r'(:\d+)?(/.*)?$'
)


class ScanRequest(BaseModel):
    url: str

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("URL is required")
        if not v.startswith("http://") and not v.startswith("https://"):
            v = "https://" + v
        if not URL_RE.match(v):
            raise ValueError("Invalid URL format")
        blocked = ["localhost", "127.", "0.0.0.0", "169.254.", "10.", "192.168.", "::1"]
        for b in blocked:
            if b in v.lower():
                raise ValueError("Scanning local/private addresses is not allowed")
        return v


@app.post("/api/scan")
async def scan_stream(req: ScanRequest):
    queue: asyncio.Queue = asyncio.Queue()

    async def progress_cb(message: str, pct: int):
        await queue.put({"progress": pct, "message": message, "complete": False})

    async def run_and_signal():
        try:
            result = await run_scan(req.url, progress_cb)
            result["scanned_at"] = datetime.now(timezone.utc).isoformat()
            await queue.put({"progress": 100, "message": "Done", "complete": True, "result": result})
        except Exception as e:
            await queue.put({"complete": True, "error": str(e)})

    async def generate():
        task = asyncio.create_task(run_and_signal())
        try:
            while True:
                item = await asyncio.wait_for(queue.get(), timeout=55)
                yield f"data: {json.dumps(item)}\n\n"
                if item.get("complete"):
                    break
        except asyncio.TimeoutError:
            yield f"data: {json.dumps({'complete': True, 'error': 'Scan timed out (55s limit on serverless)'})}\n\n"
        finally:
            task.cancel()

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/health")
async def health():
    return {"status": "ok"}
