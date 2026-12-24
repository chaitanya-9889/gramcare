import os

from fastapi import FastAPI

app = FastAPI(title="gramcare local-node")


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "local-node",
        "project": "gramcare",
        "clinic_id": os.getenv("CLINIC_ID", "unconfigured"),
        "node_state": "LOCKED",
    }
