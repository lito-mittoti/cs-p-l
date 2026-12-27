"""SQLite data access layer (parameterized queries and transactions, no FastAPI)."""

from __future__ import annotations

import logging
import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection

logger = logging.getLogger(__name__)


class RepositoryError(Exception):
    """Base error for the data access layer."""


class NotFoundError(RepositoryError):
    """Requested resource or referenced category does not exist."""


class ConflictError(RepositoryError):
    """Unique or foreign key constraint violation."""


class DatabaseOperationError(RepositoryError):
    """Technical SQLite operational error."""


def _row_to_category(row: sqlite3.Row) -> dict[str, Any]:
    return {"id": int(row["id"]), "name": str(row["name"])}


def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "code": str(row["code"]),
        "title": str(row["title"]),
        "category_id": int(row["category_id"]),
        "category_name": str(row["category_name"]),
        "value": float(row["value"]),
        "status": str(row["status"]),
    }


def list_categories() -> list[dict[str, Any]]:
    """Return all categories ordered by id ascending."""
    try:
        with closing(get_connection()) as connection:
            rows = connection.execute(
                "SELECT id, name FROM categories ORDER BY id ASC"
            ).fetchall()
            return [_row_to_category(row) for row in rows]
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to list categories from SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc


def create_category(name: str) -> dict[str, Any]:
    """Create a category or raise ConflictError on duplicate name."""
    try:
        with closing(get_connection()) as connection:
            try:
                with connection:
                    cursor = connection.execute(
                        "INSERT INTO categories (name) VALUES (?)",
                        (name,),
                    )
                    category_id = cursor.lastrowid
                row = connection.execute(
                    "SELECT id, name FROM categories WHERE id = ?",
                    (category_id,),
                ).fetchone()
                return _row_to_category(row)
            except sqlite3.IntegrityError as exc:
                raise ConflictError(f"Category '{name}' already exists.") from exc
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to create category in SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc


def delete_category(category_id: int) -> None:
    """Delete an empty category (404 if missing, 409 if referenced by records)."""
    try:
        with closing(get_connection()) as connection:
            existing = connection.execute(
                "SELECT id FROM categories WHERE id = ?",
                (category_id,),
            ).fetchone()
            if existing is None:
                raise NotFoundError(f"Category id={category_id} not found.")
            try:
                with connection:
                    connection.execute(
                        "DELETE FROM categories WHERE id = ?",
                        (category_id,),
                    )
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    f"Cannot delete category id={category_id} "
                    "because it still contains records."
                ) from exc
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to delete category in SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()
    return row is not None


def _fetch_record_with_category(
    connection: sqlite3.Connection,
    record_id: int,
) -> dict[str, Any] | None:
    row = connection.execute(
        """
        SELECT
            r.id, r.code, r.title, r.category_id,
            c.name AS category_name, r.value, r.status
        FROM records AS r
        JOIN categories AS c ON c.id = r.category_id
        WHERE r.id = ?
        """,
        (record_id,),
    ).fetchone()
    return _row_to_record(row) if row is not None else None


def get_record(record_id: int) -> dict[str, Any]:
    """Return a single record with its category_name by id."""
    try:
        with closing(get_connection()) as connection:
            record = _fetch_record_with_category(connection, record_id)
            if record is None:
                raise NotFoundError(f"Record id={record_id} not found.")
            return record
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to fetch record from SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return filtered and paginated records joined with category names."""
    clauses: list[str] = []
    params: list[Any] = []
    if category_id is not None:
        clauses.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        clauses.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        clauses.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        clauses.append("instr(r.title, ?) > 0")
        params.append(q)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        "SELECT r.id, r.code, r.title, r.category_id, c.name AS category_name, "
        "r.value, r.status "
        "FROM records AS r "
        "JOIN categories AS c ON c.id = r.category_id "
        f"{where_sql} ORDER BY r.id ASC LIMIT ? OFFSET ?"
    )
    params.extend([limit, offset])

    try:
        with closing(get_connection()) as connection:
            rows = connection.execute(sql, tuple(params)).fetchall()
            return [_row_to_record(row) for row in rows]
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to list records from SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc


def create_record(data: dict[str, Any]) -> dict[str, Any]:
    """Create a record after verifying category existence and code uniqueness."""
    try:
        with closing(get_connection()) as connection:
            if not _category_exists(connection, int(data["category_id"])):
                raise NotFoundError(f"Category id={data['category_id']} not found.")
            try:
                with connection:
                    cursor = connection.execute(
                        "INSERT INTO records (code, title, category_id, value, status) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            data["code"],
                            data["title"],
                            data["category_id"],
                            data["value"],
                            data["status"],
                        ),
                    )
                    new_id = int(cursor.lastrowid)
                record = _fetch_record_with_category(connection, new_id)
                assert record is not None
                return record
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    f"Record with code '{data['code']}' already exists."
                ) from exc
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to create record in SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc


def replace_record(record_id: int, data: dict[str, Any]) -> dict[str, Any]:
    """Replace all mutable fields of an existing record while keeping its id."""
    try:
        with closing(get_connection()) as connection:
            existing = connection.execute(
                "SELECT id FROM records WHERE id = ?",
                (record_id,),
            ).fetchone()
            if existing is None:
                raise NotFoundError(f"Record id={record_id} not found.")
            if not _category_exists(connection, int(data["category_id"])):
                raise NotFoundError(f"Category id={data['category_id']} not found.")
            try:
                with connection:
                    connection.execute(
                        "UPDATE records SET code = ?, title = ?, category_id = ?, "
                        "value = ?, status = ? WHERE id = ?",
                        (
                            data["code"],
                            data["title"],
                            data["category_id"],
                            data["value"],
                            data["status"],
                            record_id,
                        ),
                    )
                record = _fetch_record_with_category(connection, record_id)
                assert record is not None
                return record
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    f"Record with code '{data['code']}' already exists."
                ) from exc
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to update record in SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc


def delete_record(record_id: int) -> None:
    """Delete a record by id or raise NotFoundError."""
    try:
        with closing(get_connection()) as connection:
            with connection:
                cursor = connection.execute(
                    "DELETE FROM records WHERE id = ?",
                    (record_id,),
                )
            if cursor.rowcount == 0:
                raise NotFoundError(f"Record id={record_id} not found.")
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to delete record in SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc


def create_records_bulk(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Atomically insert a batch of records within a single SQLite transaction."""
    seen_codes: set[str] = set()
    for item in items:
        code = str(item["code"])
        if code in seen_codes:
            raise ConflictError(f"Duplicate code '{code}' inside bulk payload.")
        seen_codes.add(code)

    try:
        with closing(get_connection()) as connection:
            created_ids: list[int] = []
            try:
                with connection:
                    for item in items:
                        cat_id = int(item["category_id"])
                        if not _category_exists(connection, cat_id):
                            raise NotFoundError(f"Category id={cat_id} not found.")
                        cursor = connection.execute(
                            "INSERT INTO records "
                            "(code, title, category_id, value, status) "
                            "VALUES (?, ?, ?, ?, ?)",
                            (
                                item["code"],
                                item["title"],
                                cat_id,
                                item["value"],
                                item["status"],
                            ),
                        )
                        created_ids.append(int(cursor.lastrowid))
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    "Unique code conflict during bulk insert; transaction rolled back."
                ) from exc

            return [
                rec
                for rec_id in created_ids
                if (rec := _fetch_record_with_category(connection, rec_id)) is not None
            ]
    except sqlite3.OperationalError as exc:
        logger.exception("Failed to bulk insert records into SQLite.")
        raise DatabaseOperationError("Database operation failed.") from exc
