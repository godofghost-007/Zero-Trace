"""Admin endpoints for operator-provided scanner configuration."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .scanner_config import ScannerConfigStore, validate_scanner_args
from .security import AuthorizationError, Principal, require_role


class ScannerConfigPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nmap: dict[str, object] | None = None
    subfinder: dict[str, object] | None = None


def create_scanner_config_app(store: ScannerConfigStore, principal_provider) -> FastAPI:
    app = FastAPI()

    def principal(request: Request, role: str = "operator") -> Principal:
        return require_role(principal_provider(request), role)

    @app.exception_handler(AuthorizationError)
    async def authorization_error(request: Request, error: AuthorizationError) -> JSONResponse:
        return JSONResponse(
            status_code=error.status_code,
            content={"error": {"code": "authorization_error", "message": str(error)}},
        )

    @app.exception_handler(ValueError)
    async def validation_error(request: Request, error: ValueError) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"error": {"code": "invalid_request", "message": str(error)}},
        )

    @app.get("/api/v1/scanner-config")
    async def get_config(request: Request) -> dict[str, object]:
        principal(request)
        return store.load()

    @app.put("/api/v1/scanner-config")
    async def put_config(payload: ScannerConfigPayload, request: Request) -> dict[str, object]:
        principal(request, "admin")
        data = payload.model_dump(exclude_none=True)
        for key in ("nmap", "subfinder"):
            if key in data and isinstance(data[key], dict):
                args = data[key].get("args")
                if args is not None:
                    validate_scanner_args(key, args)
                script = data[key].get("script")
                if script is not None and not isinstance(script, str):
                    raise ValueError(f"{key}.script must be a string")
        return store.save(data)

    return app
