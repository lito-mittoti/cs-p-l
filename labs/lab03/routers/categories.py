"""FastAPI routes for incident categories."""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Response, status

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="List incident categories",
)
def get_categories() -> list[CategoryRead]:
    """Return all categories sorted by id ascending."""
    try:
        return repository.list_categories()
    except repository.DatabaseOperationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Internal database error.",
        ) from exc


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new category",
    responses={409: {"description": "Category name already exists"}},
)
def post_category(payload: CategoryCreate) -> CategoryRead:
    """Create a new incident category."""
    try:
        return repository.create_category(payload.name)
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
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an empty category",
    responses={
        404: {"description": "Category not found"},
        409: {"description": "Category still contains records"},
    },
)
def delete_category_endpoint(
    category_id: Annotated[int, Path(gt=0, description="Positive category ID")],
) -> Response:
    """Delete a category if it has no associated records."""
    try:
        repository.delete_category(category_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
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
