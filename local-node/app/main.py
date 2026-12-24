"""FastAPI entrypoint for the gramcare offline-first local clinic node."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.routers import alerts, audit, auth, node, patients, pharmacy
from app.security.key_provider import node_state

LOCK_EXEMPT_PATHS = frozenset({"/api/v1/node/setup", "/api/v1/node/unlock"})

app = FastAPI(title="gramcare local-node")


@app.middleware("http")
async def locked_node_guard(request: Request, call_next):
    normalized_path = request.url.path.rstrip("/") or "/"
    if (
        normalized_path.startswith("/api/v1/")
        and normalized_path not in LOCK_EXEMPT_PATHS
        and not node_state.is_unlocked()
    ):
        return JSONResponse(
            status_code=503,
            content={"detail": "Node is LOCKED"},
        )
    return await call_next(request)


app.include_router(node.router)
app.include_router(auth.router)
app.include_router(patients.router)
app.include_router(pharmacy.router)
app.include_router(alerts.router)
app.include_router(audit.router)
