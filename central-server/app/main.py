from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="gramcare central-server")


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "central-server",
        "project": "gramcare",
    }


@app.get("/api/v1/mtls-ping")
def mtls_ping(
    x_client_cert_verify: str | None = Header(default=None, alias="X-Client-Cert-Verify"),
    x_client_cert_cn: str | None = Header(default=None, alias="X-Client-Cert-CN"),
    x_client_cert_serial: str | None = Header(default=None, alias="X-Client-Cert-Serial"),
) -> dict[str, str]:
    if x_client_cert_verify != "SUCCESS" or not x_client_cert_cn or not x_client_cert_cn.strip():
        raise HTTPException(
            status_code=403,
            detail="Client certificate verification required",
        )
    return {
        "status": "verified",
        "clinic_id": x_client_cert_cn.strip(),
        "cert_serial": (x_client_cert_serial or "").strip(),
    }
