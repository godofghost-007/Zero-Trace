"""Intel Guard remediation queue API.

The queue is server-side and owner-scoped. Creating an item only renders a
reviewable script. Running an item is a separate, explicit, admin-only action
that applies one bounded firewall rule on the ZeroTrace host and records the
real command output.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .remediation_runner import (
    RemediationRunner,
    build_remediation_script,
)
from .remediation_store import RemediationStore
from .security import AuthorizationError, Principal, require_role

_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_TARGET_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", re.IGNORECASE)
_PROTOCOLS = {"tcp", "udp"}


class CreateRemediationRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    scopeId: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=253)
    assetId: str = Field(min_length=1, max_length=253)
    serviceId: str = Field(min_length=1, max_length=253)
    cveId: str = Field(min_length=1, max_length=32)
    protocol: str = Field(min_length=3, max_length=3)
    port: int = Field(ge=1, le=65535)


class ConfirmRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    confirm: bool = False


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _item_id(
    owner: str, scope_id: str, target: str, protocol: str, port: int, cve_id: str
) -> str:
    seed = ":".join([owner, scope_id, target, protocol, str(port), cve_id])
    return "rem-" + hashlib.sha256(seed.encode()).hexdigest()[:16]


def create_remediation_app(
    store: RemediationStore,
    principal_provider,
    runner: RemediationRunner | None = None,
) -> FastAPI:
    app = FastAPI()
    runner = runner or RemediationRunner()

    def principal(request: Request, role: str = "operator") -> Principal:
        return require_role(principal_provider(request), role)

    @app.exception_handler(AuthorizationError)
    async def authorization_error(
        request: Request, error: AuthorizationError
    ) -> JSONResponse:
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

    @app.get("/api/v1/remediation")
    async def list_items(
        request: Request,
        from_date: str | None = Query(None, alias="from"),
        to_date: str | None = Query(None, alias="to"),
        day: str | None = Query(None, alias="day"),
    ) -> dict[str, object]:
        actor = principal(request)
        items = store.list_for_owner(
            actor.subject, from_date=from_date, to_date=to_date, day=day
        )
        return {"items": items, "total": len(items)}

    @app.post("/api/v1/remediation", status_code=201)
    async def create_item(
        payload: CreateRemediationRequest, request: Request
    ) -> dict[str, object]:
        actor = principal(request)
        protocol = payload.protocol.strip().lower()
        if protocol not in _PROTOCOLS:
            raise ValueError("protocol must be tcp or udp")
        cve_id = payload.cveId.strip().upper()
        if not _CVE_PATTERN.fullmatch(cve_id):
            raise ValueError("cveId must look like CVE-2024-12345")
        target = payload.target.strip().lower()
        if not _TARGET_PATTERN.fullmatch(target):
            raise ValueError("target is not a valid host name")

        remediation_id = _item_id(
            actor.subject,
            payload.scopeId,
            target,
            protocol,
            payload.port,
            cve_id,
        )
        existing = store.get(remediation_id)
        if existing is not None:
            return existing

        timestamp = _now()
        item = {
            "remediationId": remediation_id,
            "ownerId": actor.subject,
            "scopeId": payload.scopeId,
            "target": target,
            "assetId": payload.assetId,
            "serviceId": payload.serviceId,
            "cveId": cve_id,
            "protocol": protocol,
            "port": payload.port,
            "script": build_remediation_script(
                target=target,
                cve_id=cve_id,
                protocol=protocol,
                port=payload.port,
            ),
            "status": "queued",
            "createdAt": timestamp,
            "updatedAt": timestamp,
            "runCount": 0,
            "lastRun": None,
        }
        store.save(item)
        return item

    def _owned(remediation_id: str, actor: Principal) -> dict[str, object]:
        item = store.get(remediation_id)
        if item is None or item.get("ownerId") != actor.subject:
            raise AuthorizationError("Remediation item not found", 404)
        return item

    @app.post("/api/v1/remediation/{remediation_id}/run")
    async def run_item(
        remediation_id: str, payload: ConfirmRequest, request: Request
    ) -> dict[str, object]:
        actor = principal(request, "admin")
        if not payload.confirm:
            raise ValueError(
                "confirm must be true: running a remediation changes firewall state"
            )
        item = _owned(remediation_id, actor)
        result = runner.apply(str(item["protocol"]), int(item["port"]))
        item = dict(item)
        item["status"] = "applied" if result.ok else "failed"
        item["updatedAt"] = _now()
        item["runCount"] = int(item.get("runCount") or 0) + 1
        item["lastRun"] = {**result.as_dict(), "at": item["updatedAt"]}
        store.save(item)
        return item

    @app.post("/api/v1/remediation/{remediation_id}/revert")
    async def revert_item(
        remediation_id: str, payload: ConfirmRequest, request: Request
    ) -> dict[str, object]:
        actor = principal(request, "admin")
        if not payload.confirm:
            raise ValueError("confirm must be true to revert a firewall rule")
        item = _owned(remediation_id, actor)
        result = runner.revert(str(item["protocol"]), int(item["port"]))
        item = dict(item)
        item["status"] = "reverted" if result.ok else "failed"
        item["updatedAt"] = _now()
        item["runCount"] = int(item.get("runCount") or 0) + 1
        item["lastRun"] = {**result.as_dict(), "at": item["updatedAt"]}
        store.save(item)
        return item

    @app.delete("/api/v1/remediation/{remediation_id}")
    async def delete_item(remediation_id: str, request: Request) -> dict[str, object]:
        actor = principal(request)
        if not store.delete(remediation_id, actor.subject):
            raise AuthorizationError("Remediation item not found", 404)
        return {"deleted": remediation_id}

    return app
