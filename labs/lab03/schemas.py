"""Pydantic 2 request and response models for Lab 3 (Variant 7)."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

StatusType = Literal["new", "in_progress", "done"]


class CategoryCreate(BaseModel):
    """Request model for creating an incident category."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
        json_schema_extra={"examples": [{"name": "cloud"}]},
    )

    name: str = Field(min_length=2, max_length=40, description="Incident category.")


class CategoryRead(CategoryCreate):
    """Response model for an incident category."""

    id: int = Field(gt=0, description="Unique category identifier.")


class RecordCreate(BaseModel):
    """Request model for creating an incident response time record (minutes)."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "code": "V07-TEST",
                    "title": "Test incident response",
                    "category_id": 1,
                    "value": 22.5,
                    "status": "new",
                }
            ]
        },
    )

    code: str = Field(min_length=3, max_length=40, description="Unique record code.")
    title: str = Field(min_length=3, max_length=120, description="Measurement title.")
    category_id: int = Field(gt=0, description="Existing category identifier.")
    value: float = Field(
        ge=0.0,
        allow_inf_nan=False,
        description="Response duration in minutes.",
    )
    status: StatusType = Field(description="Processing status.")

    @field_validator("category_id", "value", mode="before")
    @classmethod
    def reject_bool(cls, val: Any) -> Any:
        """Reject boolean values for numeric fields."""
        if isinstance(val, bool):
            raise ValueError("Boolean value is not allowed.")
        return val


class RecordReplace(RecordCreate):
    """Request model for full record replacement (PUT)."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "code": "V07-TEST",
                    "title": "Updated incident response",
                    "category_id": 2,
                    "value": 31.5,
                    "status": "done",
                }
            ]
        },
    )


class RecordRead(RecordCreate):
    """Response model with full record data and category name."""

    id: int = Field(gt=0)
    category_name: str


class StudentInfo(BaseModel):
    """Metadata returned from shared/student.py."""

    student_name: str
    group_name: str
    variant_number: int


class PingResponse(BaseModel):
    """Health check response."""

    status: Literal["ok"]
