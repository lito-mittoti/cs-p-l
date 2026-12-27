"""Initial SQLite database seeding from data/seed.json (Variant 7)."""

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from pydantic import ValidationError

from labs.lab03.database import BASE_DIR, get_connection, initialize_database
from labs.lab03.schemas import CategoryRead, RecordCreate

SEED_PATH = BASE_DIR / "data" / "seed.json"


def load_and_validate_seed(
    seed_path: Path = SEED_PATH,
) -> tuple[list[CategoryRead], list[RecordCreate]]:
    """Load and validate seed data from JSON."""
    raw = json.loads(seed_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Root element of seed.json must be a JSON object.")
    raw_categories = raw.get("categories")
    raw_records = raw.get("records")
    if not isinstance(raw_categories, list) or not isinstance(raw_records, list):
        raise ValueError("seed.json must contain 'categories' and 'records' arrays.")
    categories = [CategoryRead.model_validate(item) for item in raw_categories]
    records = [RecordCreate.model_validate(item) for item in raw_records]
    return categories, records


def seed_database(seed_path: Path = SEED_PATH) -> bool:
    """Populate an empty database with categories and records in one transaction."""
    initialize_database()
    categories, records = load_and_validate_seed(seed_path)

    with closing(get_connection()) as connection:
        cat_count = connection.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        rec_count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        if cat_count > 0 or rec_count > 0:
            print(
                f"Database already contains data "
                f"(categories: {cat_count}, records: {rec_count}). "
                "Skipping seed without changes."
            )
            return False

        try:
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(cat.id, cat.name) for cat in categories],
                )
                connection.executemany(
                    "INSERT INTO records (code, title, category_id, value, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        (rec.code, rec.title, rec.category_id, rec.value, rec.status)
                        for rec in records
                    ],
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError(
                f"Integrity constraint violation during seeding: {exc}"
            ) from exc

    print(
        f"Seeding completed: inserted {len(categories)} categories "
        f"and {len(records)} records."
    )
    return True


def main() -> int:
    """Entry point for python -m labs.lab03.seed."""
    try:
        seed_database()
        return 0
    except (
        OSError,
        json.JSONDecodeError,
        ValidationError,
        ValueError,
        sqlite3.Error,
    ) as exc:
        print(f"Database seeding error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
