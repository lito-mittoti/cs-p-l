"""FastAPI application for Lab 3 (Variant 7): Incident Response Time API."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import DOMAIN_DESCRIPTION, DOMAIN_TITLE
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import PingResponse, StudentInfo
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize missing SQLite tables on application startup."""
    initialize_database()
    yield


app = FastAPI(
    title=DOMAIN_TITLE,
    description=DOMAIN_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get(
    "/ping",
    response_model=PingResponse,
    tags=["System"],
    summary="API health check",
)
def ping() -> PingResponse:
    """Return service readiness status."""
    return PingResponse(status="ok")


@app.get(
    "/student",
    response_model=StudentInfo,
    tags=["System"],
    summary="Group and variant metadata",
)
def get_student() -> StudentInfo:
    """Return metadata from shared/student.py."""
    return StudentInfo(
        student_name=STUDENT_NAME,
        group_name=GROUP_NAME,
        variant_number=VARIANT_NUMBER,
    )
