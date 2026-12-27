"""FastAPI routes for record CRUD and atomic bulk creation."""

from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response, status

from labs.lab03 import repository
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace, StatusType

router = APIRouter(prefix="/records", tags=["Records"])

POST_RECORD_EXAMPLES = {
    "valid_201": {
        "summary": "Valid record (201 Created)",
        "value": {
            "code": "V07-TEST",
            "title": "Test incident response",
            "category_id": 1,
            "value": 22.5,
            "status": "new",
        },
    },
    "invalid_422": {
        "summary": "Negative value (422 Validation Error)",
        "value": {
            "code": "V07-BAD",
            "title": "Invalid negative duration",
            "category_id": 1,
            "value": -5.0,
            "status": "new",
        },
    },
    "duplicate_409": {
        "summary": "Duplicate code V07-01 (409 Conflict)",
        "value": {
            "code": "V07-01",
            "title": "Duplicate code test",
            "category_id": 1,
            "value": 15.0,
            "status": "new",
        },
    },
}

BULK_EXAMPLES = {
    "rollback_409": {
        "summary": "Rollback on duplicate V07-01 (409 Conflict)",
        "value": [
            {
                "code": "V07-ROLLBACK",
                "title": "First batch item",
                "category_id": 1,
                "value": 15.0,
                "status": "new",
            },
            {
                "code": "V07-01",
                "title": "Duplicate existing code",
                "category_id": 2,
                "value": 20.0,
                "status": "new",
            },
        ],
    },
    "valid_bulk_201": {
        "summary": "Valid batch of 2 records (201 Created)",
        "value": [
            {
                "code": "V07-B01",
                "title": "Batch measurement 01",
                "category_id": 1,
                "value": 14.5,
                "status": "new",
            },
            {
                "code": "V07-B02",
                "title": "Batch measurement 02",
                "category_id": 3,
                "value": 28.0,
                "status": "in_progress",
            },
        ],
    },
}


@router.get(
    "",
    response_model=list[RecordRead],
    summary="List records with optional filters",
)
def get_records(
    category_id: Annotated[int | None, Query(gt=0)] = None,
    record_status: Annotated[StatusType | None, Query(alias="status")] = None,
    min_value: Annotated[float | None, Query(ge=0.0, allow_inf_nan=False)] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[RecordRead]:
    """Return records filtered with AND conditions and paginated by id."""
    try:
        return repository.list_records(
            category_id=category_id,
            status=record_status,
            min_value=min_value,
            q=q,
            limit=limit,
            offset=offset,
        )
    except repository.DatabaseOperationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Internal database error.",
        ) from exc


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Atomically create a batch of records",
    responses={
        404: {"description": "Referenced category not found"},
        409: {"description": "Duplicate code in database or batch"},
    },
)
def post_records_bulk(
    payload: Annotated[
        list[RecordCreate],
        Body(
            min_length=1,
            max_length=100,
            openapi_examples=BULK_EXAMPLES,
        ),
    ],
) -> list[RecordRead]:
    """Save a batch of records in a single transaction (all or nothing)."""
    try:
        return repository.create_records_bulk([item.model_dump() for item in payload])
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except repository.DatabaseOperationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Internal database error.",
        ) from exc


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Get a single record by ID",
    responses={404: {"description": "Record not found"}},
)
def get_record_by_id(record_id: Annotated[int, Path(gt=0)]) -> RecordRead:
    """Return a single record along with its category_name."""
    try:
        return repository.get_record(record_id)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except repository.DatabaseOperationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Internal database error.",
        ) from exc


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new record",
    responses={
        404: {"description": "Category not found"},
        409: {"description": "Duplicate record code"},
    },
)
def post_record(
    payload: Annotated[
        RecordCreate,
        Body(openapi_examples=POST_RECORD_EXAMPLES),
    ],
) -> RecordRead:
    """Create a new incident response measurement record."""
    try:
        return repository.create_record(payload.model_dump())
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except repository.DatabaseOperationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Internal database error.",
        ) from exc


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Replace all mutable fields of a record",
    responses={
        404: {"description": "Record or category not found"},
        409: {"description": "Duplicate record code"},
    },
)
def put_record(
    record_id: Annotated[int, Path(gt=0)],
    payload: RecordReplace,
) -> RecordRead:
    """Fully replace mutable fields of an existing record."""
    try:
        return repository.replace_record(record_id, payload.model_dump())
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except repository.DatabaseOperationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Internal database error.",
        ) from exc


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a record",
    responses={404: {"description": "Record not found"}},
)
def delete_record_endpoint(record_id: Annotated[int, Path(gt=0)]) -> Response:
    """Delete a record by id."""
    try:
        repository.delete_record(record_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except repository.DatabaseOperationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Internal database error.",
        ) from exc
