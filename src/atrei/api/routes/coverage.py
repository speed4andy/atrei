"""Coverage ledger (OpenAPI import) and OAST token / callback API."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from atrei.api.deps import AuditDep, CurrentAuth, DbSession
from atrei.api.schemas import (
    CoverageEntryOut,
    CoverageImportOut,
    CoverageOut,
    OastCallbackAck,
    OastCallbackOut,
    OastTokenCreate,
    OastTokenList,
    OastTokenOut,
    OpenApiImport,
)
from atrei.db.models import Engagement, OastToken, utcnow
from atrei.services.coverage import (
    CoverageError,
    CoverageNotFound,
    build_coverage,
    import_openapi_spec,
)
from atrei.services.oast import (
    MAX_BODY_BYTES,
    OastError,
    OastExpired,
    OastNotFound,
    create_oast_token,
    get_oast_token,
    list_oast_tokens,
    record_oast_callback,
)

coverage_router = APIRouter(tags=["coverage"])


def _oast_out(row: OastToken) -> OastTokenOut:
    return OastTokenOut(
        id=row.id,
        engagement_id=row.engagement_id,
        token=row.token,
        description=row.description,
        created_by=row.created_by,
        created_at=(row.created_at.isoformat() + "Z") if row.created_at else "",
        expires_at=(row.expires_at.isoformat() + "Z") if row.expires_at else "",
        expired=bool(row.expires_at and utcnow() > row.expires_at),
        callback_count=int(row.callback_count or 0),
        first_callback_at=(row.first_callback_at.isoformat() + "Z")
        if row.first_callback_at
        else None,
        last_callback_at=(row.last_callback_at.isoformat() + "Z") if row.last_callback_at else None,
        callbacks=[OastCallbackOut(**item) for item in (row.callbacks or [])],
        callback_url=f"/api/v1/oast/callback/{row.token}",
    )


# --------------------------------------------------------------------------- coverage


@coverage_router.post(
    "/engagements/{engagement_id}/api-spec",
    response_model=CoverageImportOut,
    status_code=status.HTTP_201_CREATED,
)
def import_api_spec_endpoint(
    engagement_id: str,
    payload: OpenApiImport,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> CoverageImportOut:
    try:
        result = import_openapi_spec(db, engagement_id, payload.content, actor=auth.user.username)
    except CoverageNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CoverageError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "coverage.spec_imported",
        subject=engagement_id,
        details={
            "imported": result["imported"],
            "endpoints_total": result["endpoints_total"],
            "spec_version": result["spec_version"],
        },
    )
    return CoverageImportOut(**result)


@coverage_router.get("/engagements/{engagement_id}/coverage", response_model=CoverageOut)
def get_coverage_endpoint(engagement_id: str, db: DbSession, _auth: CurrentAuth) -> CoverageOut:
    try:
        report = build_coverage(db, engagement_id)
    except CoverageNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return CoverageOut(
        engagement_id=report["engagement_id"],
        entries=[CoverageEntryOut(**entry) for entry in report["entries"]],
        totals=report["totals"],
    )


# --------------------------------------------------------------------------- OAST tokens


def _require_engagement(db: Session, engagement_id: str) -> Engagement:
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Engagement not found")
    return engagement


@coverage_router.post(
    "/engagements/{engagement_id}/oast-tokens",
    response_model=OastTokenOut,
    status_code=status.HTTP_201_CREATED,
)
def create_oast_token_endpoint(
    engagement_id: str,
    payload: OastTokenCreate,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> OastTokenOut:
    try:
        row = create_oast_token(
            db,
            engagement_id=engagement_id,
            description=payload.description,
            created_by=auth.user.username,
            ttl_hours=payload.ttl_hours,
        )
    except OastNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except OastError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "oast_token.created",
        subject=row.id,
        details={
            "engagement_id": row.engagement_id,
            "description": row.description,
            "expires_at": row.expires_at.isoformat() + "Z",
        },
    )
    return _oast_out(row)


@coverage_router.get("/engagements/{engagement_id}/oast-tokens", response_model=OastTokenList)
def list_oast_tokens_endpoint(
    engagement_id: str, db: DbSession, _auth: CurrentAuth
) -> OastTokenList:
    _require_engagement(db, engagement_id)
    rows = list_oast_tokens(db, engagement_id=engagement_id)
    items = [_oast_out(row) for row in rows]
    return OastTokenList(items=items, total=len(items))


@coverage_router.get("/oast-tokens/{token_id}", response_model=OastTokenOut)
def get_oast_token_endpoint(token_id: str, db: DbSession, _auth: CurrentAuth) -> OastTokenOut:
    try:
        row = get_oast_token(db, token_id)
    except OastNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return _oast_out(row)


# --------------------------------------------------------------------------- OAST callbacks


async def _read_limited_body(request: Request, limit: int = MAX_BODY_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        take = chunk[: limit - total]
        chunks.append(take)
        total += len(take)
        if total >= limit:
            break
    return b"".join(chunks)


async def _handle_oast_callback(
    token: str, request: Request, db: DbSession, *, include_body: bool
) -> Response:
    body = await _read_limited_body(request) if include_body else b""
    query = request.url.query or ""
    headers: dict[str, Any] = {key: value for key, value in request.headers.items()}
    remote_ip = request.client.host if request.client is not None else "unknown"
    try:
        record_oast_callback(
            db,
            request.app.state.settings,
            token,
            remote_ip=remote_ip,
            method=request.method,
            path=request.url.path,
            query=query,
            headers=headers,
            body=body,
        )
    except OastNotFound:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"status": "unknown"})
    except OastExpired:
        return JSONResponse(status_code=status.HTTP_410_GONE, content={"status": "expired"})
    return JSONResponse(status_code=status.HTTP_200_OK, content={"status": "ok"})


@coverage_router.get("/oast/callback/{token}", response_model=OastCallbackAck)
async def oast_callback_get(token: str, request: Request, db: DbSession) -> Response:
    """Public OAST callback endpoint (token correlation, redacted evidence)."""
    return await _handle_oast_callback(token, request, db, include_body=False)


@coverage_router.post("/oast/callback/{token}", response_model=OastCallbackAck)
async def oast_callback_post(token: str, request: Request, db: DbSession) -> Response:
    """Public OAST callback endpoint for POST-based interactions."""
    return await _handle_oast_callback(token, request, db, include_body=True)
