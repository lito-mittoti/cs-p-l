"""Task 3 (Lab 1, Variant 7): Secure hashing, CSV database, and JSON logging."""

import csv
import functools
import hashlib
import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from shared.student import VARIANT_NUMBER

HASH_ALGORITHM = "sha384"
MIN_PASSWORD_LENGTH = 15
PERSONAL_SALT = f"{VARIANT_NUMBER:05d}"

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
USERS_CSV_PATH = DATA_DIR / "users.csv"
LOG_JSON_PATH = DATA_DIR / "log.json"

USERS_TO_REGISTER: tuple[tuple[str, str], ...] = (
    ("incident_lead", "CSIRT#Response2026!"),
    ("soc_analyst01", "Monitor!Alert#9876"),
    ("net_defender", "Firewa11@Shield2026"),
    ("malware_lab07", "Reverse#Eng!2026Lab"),
    ("sec_auditor", "Audit$Compliance77!"),
    ("cloud_guard", "ZeroTrust@Cloud2026"),
    ("crypto_dev", "Sha384#SaltVault99!"),
    ("sys_operator", "Backup!Control2026#"),
    ("threat_hunt", "Hunt@Indicators2026"),
    ("helpdesk_sec", "Ticket#Support2026!"),
)


class ValidationError(Exception):
    """Raised when a password violates the minimum length requirement."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Compute the SHA-384 hex digest of password concatenated with salt."""
    if not password or not salt:
        raise ValueError("Password and salt must not be empty.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Password length ({len(password)}) is below minimum "
            f"({MIN_PASSWORD_LENGTH} characters)."
        )
    hasher = hashlib.new(HASH_ALGORITHM)
    hasher.update(f"{password}{salt}".encode())
    return hasher.hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Create a user record with a salted password hash."""
    if not username:
        raise ValueError("Username must not be empty.")
    hash_value = generate_hash(password, salt=PERSONAL_SALT)
    return username, hash_value


def create_users(users_list: tuple[tuple[str, str], ...]) -> Path:
    """Register users and persist them to a CSV file."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with USERS_CSV_PATH.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["username", "password_hash"])
        for username, password in users_list:
            writer.writerow(create_user(username, password))
    return USERS_CSV_PATH


def load_users_db() -> list[tuple[str, str]]:
    """Read the user database from CSV into a list of tuples."""
    users_db: list[tuple[str, str]] = []
    with USERS_CSV_PATH.open("r", encoding="utf-8", newline="") as csv_file:
        reader = csv.reader(csv_file)
        next(reader, None)
        for row in reader:
            if len(row) >= 2:
                users_db.append((row[0], row[1]))
    return users_db


def log_event(func: Callable[..., bool]) -> Callable[..., bool]:
    """Decorator that records every login attempt to log.json."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> bool:
        username = args[0] if args else kwargs.get("username", "unknown")
        success = False
        try:
            success = func(*args, **kwargs)
            return success
        finally:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            entry = {
                "event": func.__name__,
                "user": str(username),
                "result": "success" if success else "failure",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": [str(username)],
                "kwargs": {k: v for k, v in kwargs.items() if k != "password"},
            }
            existing: list[dict[str, Any]] = []
            if LOG_JSON_PATH.exists():
                try:
                    raw = json.loads(LOG_JSON_PATH.read_text(encoding="utf-8"))
                    if isinstance(raw, list):
                        existing = raw
                except (json.JSONDecodeError, OSError):
                    existing = []
            existing.append(entry)
            LOG_JSON_PATH.write_text(
                json.dumps(existing, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

    return wrapper


@log_event
def login(
    username: str,
    password: str,
    users_db: list[tuple[str, str]] | None = None,
) -> bool:
    """Authenticate a user against users_db (or users.csv if omitted)."""
    if not username or not password:
        raise ValueError("Username and password must not be empty.")
    db_records = users_db if users_db is not None else load_users_db()
    password_hash = generate_hash(password, salt=PERSONAL_SALT)
    return any(
        db_user == username and db_hash == password_hash
        for db_user, db_hash in db_records
    )


def run_task3() -> None:
    """Run registration, CSV loading, authentication checks, and error handling."""
    print("\n" + "=" * 80)
    print("TASK 3: HASHING (SHA-384), CSV DATABASE, AND JSON LOGGING")
    print("=" * 80)
    print(
        f"Algorithm: {HASH_ALGORITHM} | Min length: {MIN_PASSWORD_LENGTH} | "
        f"Salt: '{PERSONAL_SALT}'\n"
    )
    if LOG_JSON_PATH.exists():
        LOG_JSON_PATH.unlink()

    try:
        csv_path = create_users(USERS_TO_REGISTER)
        print(f"[OK] Registered {len(USERS_TO_REGISTER)} users into {csv_path.name}")
        users_db = load_users_db()
        print("\nLoaded user database (users.csv):")
        print(f"{'#':>2} | {'Username':<16} | {'SHA-384 Hash (first 48 chars)'}")
        print("-" * 74)
        for idx, (user, pwd_hash) in enumerate(users_db, start=1):
            print(f"{idx:>2} | {user:<16} | {pwd_hash[:48]}...")

        print("\nAuthentication checks:")
        attempts = [
            ("incident_lead", "CSIRT#Response2026!"),
            ("soc_analyst01", "WrongPassword123456!"),
            ("net_defender", "short"),
            ("", "CSIRT#Response2026!"),
        ]
        for uname, pwd in attempts:
            try:
                ok = login(uname, pwd, users_db)
                print(f"  login('{uname}') -> {'SUCCESS' if ok else 'FAILURE'}")
            except (ValidationError, ValueError) as exc:
                print(f"  login('{uname}') -> Error ({type(exc).__name__}): {exc}")

        print(f"\nAudit log ({LOG_JSON_PATH.name}):")
        print(LOG_JSON_PATH.read_text(encoding="utf-8"))
    except (
        FileNotFoundError,
        PermissionError,
        OSError,
        ValidationError,
        ValueError,
    ) as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    run_task3()
