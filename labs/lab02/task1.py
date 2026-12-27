"""Task 1 (Lab 2): OOP model for User, Admin, Session, AuditLog, and UserAccount."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PBKDF2_ITERATIONS = 100_000
SESSION_TIMEOUT_SEC = 900
EMAIL_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


class User:
    """Base user account model with salted PBKDF2-HMAC-SHA256 password hashing."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        if not username or not username.strip():
            raise ValueError("Username must not be empty.")
        self.username: str = username.strip()
        self._email: str = ""
        self.email = email
        self.role: str = role
        self.active: bool = active
        self.__password_salt: bytes = b""
        self.__password_hash: bytes = b""
        self.set_password(password)

    @property
    def email(self) -> str:
        """Return the user's email address."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Validate and set the user's email address."""
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value.strip()):
            raise ValueError(f"Invalid email format: '{value}'")
        self._email = value.strip()

    def set_password(self, password: str) -> None:
        """Generate a random salt and store the PBKDF2-HMAC-SHA256 digest."""
        if not isinstance(password, str) or len(password) < 8:
            raise ValueError("Password must be a string of at least 8 characters.")
        salt = os.urandom(16)
        pwd_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )
        self.__password_salt = salt
        self.__password_hash = pwd_hash

    def check_password(self, password: str) -> bool:
        """Verify password using constant-time comparison."""
        if not isinstance(password, str) or not self.__password_hash:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(self.__password_hash, candidate)

    def deactivate(self) -> None:
        """Deactivate the user account."""
        self.active = False

    def __str__(self) -> str:
        status = "active" if self.active else "inactive"
        return (
            f"User(username='{self.username}', email='{self.email}', "
            f"role='{self.role}', status='{status}')"
        )


class Admin(User):
    """Administrator model (inherits from User) with a set of permissions."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: set[str] | list[str] | None = None,
        active: bool = True,
    ) -> None:
        super().__init__(
            username=username,
            email=email,
            password=password,
            role="admin",
            active=active,
        )
        self.permissions: set[str] = (
            set(permissions) if permissions is not None else set()
        )

    def grant_permission(self, permission: str) -> None:
        """Grant a permission to the administrator."""
        if not permission or not permission.strip():
            raise ValueError("Permission name must not be empty.")
        self.permissions.add(permission.strip())

    def revoke_permission(self, permission: str) -> None:
        """Revoke a permission from the administrator."""
        self.permissions.discard(permission.strip())

    def has_permission(self, permission: str) -> bool:
        """Check whether the administrator has the given permission."""
        return permission in self.permissions

    def __str__(self) -> str:
        status = "active" if self.active else "inactive"
        perms = ", ".join(sorted(self.permissions)) if self.permissions else "none"
        return (
            f"Admin(username='{self.username}', email='{self.email}', "
            f"status='{status}', permissions=[{perms}])"
        )


class Session:
    """Active user session tracking UTC login and last activity timestamps."""

    def __init__(self, ip: str, login_time: datetime | None = None) -> None:
        now = login_time if login_time is not None else datetime.now(UTC)
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        self.ip: str = ip
        self.login_time: datetime = now
        self.last_activity: datetime = now

    def touch(self) -> None:
        """Update last_activity to the current UTC time."""
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        """Check whether the session is still within timeout_sec."""
        if (
            isinstance(timeout_sec, bool)
            or not isinstance(timeout_sec, int)
            or timeout_sec <= 0
        ):
            raise ValueError("timeout_sec must be a positive integer.")
        elapsed = datetime.now(UTC) - self.last_activity
        return elapsed <= timedelta(seconds=timeout_sec)

    def __str__(self) -> str:
        return (
            f"Session(ip='{self.ip}', "
            f"login_time='{self.login_time.isoformat()}', "
            f"last_activity='{self.last_activity.isoformat()}')"
        )


@dataclass
class AuditEntry:
    """Single security audit log entry."""

    timestamp: datetime
    username: str
    action: str

    def format_line(self) -> str:
        """Return a formatted text representation of the audit entry."""
        ts = self.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
        return f"[{ts}] user='{self.username}' action='{self.action}'"


class AuditLog:
    """Audit log storing authentication and session lifecycle events."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    @property
    def entries(self) -> list[AuditEntry]:
        """Return a shallow copy of stored audit entries."""
        return list(self._entries)

    def add_log(self, username: str, action: str) -> None:
        """Append a new event with the current UTC timestamp."""
        self._entries.append(
            AuditEntry(
                timestamp=datetime.now(UTC),
                username=username,
                action=action,
            )
        )

    def show_all(self) -> str:
        """Return all audit log entries as a formatted string."""
        if not self._entries:
            return "(Audit log is empty)"
        return "\n".join(entry.format_line() for entry in self._entries)


class UserAccount:
    """Composition of User, Session, and AuditLog with controlled key access."""

    ALLOWED_KEYS = ("user", "session", "audit_log")

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        if not isinstance(user, User):
            raise TypeError("'user' must be an instance of User.")
        if session is not None and not isinstance(session, Session):
            raise TypeError("'session' must be an instance of Session or None.")
        if audit_log is not None and not isinstance(audit_log, AuditLog):
            raise TypeError("'audit_log' must be an instance of AuditLog.")
        self.user: User = user
        self.session: Session | None = session
        self.audit_log: AuditLog = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        """Authenticate user, create session on success, and log the event."""
        if (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        ):
            self.session = Session(ip=ip)
            self.session.touch()
            self.audit_log.add_log(username, "login_success")
            return True
        self.audit_log.add_log(username, "login_failure")
        return False

    def is_authenticated(self, timeout_sec: int = SESSION_TIMEOUT_SEC) -> bool:
        """Check if an active, non-expired session exists without extending it."""
        if self.session is None or not self.user.active:
            return False
        return self.session.is_active(timeout_sec)

    def logout(self) -> None:
        """Terminate the active session and record logout in the audit log."""
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str) -> User | Session | AuditLog | None:
        if key not in self.ALLOWED_KEYS:
            raise KeyError(f"Disallowed or unknown key: '{key}'")
        return getattr(self, key)

    def __setitem__(self, key: str, value: object) -> None:
        if key == "user":
            if not isinstance(value, User):
                raise TypeError("Value for 'user' must be an instance of User.")
            self.user = value
        elif key == "session":
            if value is not None and not isinstance(value, Session):
                raise TypeError("Value for 'session' must be Session or None.")
            self.session = value
        elif key == "audit_log":
            if not isinstance(value, AuditLog):
                raise TypeError("Value for 'audit_log' must be AuditLog.")
            self.audit_log = value
        else:
            raise KeyError(f"Disallowed or unknown key: '{key}'")


def run_demo() -> None:
    """Demonstrate all OOP classes, validation, permissions, timeout, and audit."""
    print("=== Task 1 Demo (OOP: User, Admin, Session, AuditLog, UserAccount) ===")
    admin = Admin(
        username="sec_admin",
        email="sec_admin@example.com",
        password="SuperSecretPassword2026!",
        permissions={"read_logs", "manage_users"},
    )
    admin.grant_permission("audit_export")
    print(f"[1] Created admin: {admin}")
    print(f"    Has 'audit_export': {admin.has_permission('audit_export')}")
    admin.revoke_permission("manage_users")
    print(f"    After revoking 'manage_users': {admin}")

    print("\n[2] Email validation via @property:")
    admin.email = "audit_admin21@cyber.example.com"
    print(f"    Updated valid email: {admin.email}")
    try:
        admin.email = "1bad@nodot"
    except ValueError as exc:
        print(f"    Expected validation error: {exc}")

    account = UserAccount(user=admin)
    print("\n[3] Failed and successful login:")
    ok_fail = account.login("sec_admin", "WrongPass999", "192.168.10.5")
    print(
        f"    Login with wrong password: {ok_fail} | "
        f"authenticated={account.is_authenticated()}"
    )
    ok_pass = account.login("sec_admin", "SuperSecretPassword2026!", "192.168.10.5")
    print(
        f"    Login with valid password: {ok_pass} | "
        f"authenticated={account.is_authenticated()}"
    )

    print("\n[4] Component access via __getitem__ / __setitem__:")
    print(f"    account['user'] -> {account['user']}")
    print(f"    account['session'] -> {account['session']}")
    try:
        _ = account["__password_hash"]
    except KeyError as exc:
        print(f"    Private field protection (KeyError): {exc}")
    try:
        account["session"] = "invalid_session"
    except TypeError as exc:
        print(f"    Type check in __setitem__ (TypeError): {exc}")

    print("\n[5] Session expiration by timeout:")
    assert account.session is not None
    account.session.last_activity = datetime.now(UTC) - timedelta(seconds=950)
    print(
        f"    After 950s inactivity (limit {SESSION_TIMEOUT_SEC}s): "
        f"authenticated={account.is_authenticated()}"
    )

    print("\n[6] Logout and audit log:")
    account.logout()
    print(f"    After logout(): session={account['session']}")
    print("\nAuditLog entries:")
    print(account["audit_log"].show_all())
