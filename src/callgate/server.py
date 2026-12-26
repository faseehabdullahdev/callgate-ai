"""FastAPI HTTP sidecar server exposing CallGate AI compliance endpoints."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from callgate import __version__
from callgate.config import PolicyConfig
from callgate.models import (
    DncAddRequest,
    DncEntry,
    GateDecision,
    GateRequest,
    ScrubRequest,
    ScrubResult,
)
from callgate.sdk import CallGate


def register_sanitized_error_handlers(application: FastAPI) -> None:
    """Install error handlers that never echo raw request inputs, PII, or tracebacks."""

    @application.exception_handler(RequestValidationError)
    async def _validation_error_handler(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        sanitized_errors = [
            {
                "loc": [part for part in err.get("loc", ()) if isinstance(part, str | int)],
                "type": str(err.get("type", "validation_error")),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "detail": "Invalid request payload.",
                "errors": sanitized_errors,
            },
        )

    @application.exception_handler(Exception)
    async def _internal_error_handler(
        _request: Request,
        _exc: Exception,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal compliance server error."},
        )


def create_app(
    policy: PolicyConfig | None = None,
    *,
    config_path: str | Path | None = None,
    db_path: str | Path | None = None,
) -> FastAPI:
    """Create a configured FastAPI application with an initialized ``CallGate`` store."""
    resolved_config_path: str | Path | None = config_path
    if policy is None and resolved_config_path is None:
        env_config = os.environ.get("CALLGATE_CONFIG")
        if env_config:
            resolved_config_path = env_config

    resolved_db_path: str | Path | None = db_path
    if resolved_db_path is None:
        env_db = os.environ.get("CALLGATE_DB")
        if env_db:
            resolved_db_path = env_db

    gate = CallGate(
        policy=policy,
        config_path=resolved_config_path,
        db_path=resolved_db_path,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await gate.initialize()
        yield

    application = FastAPI(
        title="CallGate AI",
        version=__version__,
        lifespan=lifespan,
    )
    register_sanitized_error_handlers(application)
    application.state.gate = gate

    @application.get("/health")
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "callgate-ai",
            "version": __version__,
        }

    @application.post("/v1/check", response_model=GateDecision)
    async def check_compliance(request: GateRequest) -> GateDecision:
        return await gate.check_request(request)

    @application.post("/v1/scrub", response_model=ScrubResult)
    async def scrub_pii(request: ScrubRequest) -> ScrubResult:
        return await gate.scrub(request.text)

    @application.post("/v1/dnc/add", response_model=DncEntry)
    async def add_dnc(request: DncAddRequest) -> DncEntry:
        try:
            return await gate.add_dnc(
                request.phone_number,
                reason=request.reason,
                source=request.source,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail="Invalid phone number; could not normalize to E.164.",
            ) from exc

    return application


app = create_app()
