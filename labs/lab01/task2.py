"""Task 2 (Lab 1, Variant 7): Multi-level access control system."""

USERS: dict[str, dict[str, str | int | bool]] = {
    "incident_commander": {
        "role": "incident_response",
        "clearance": 4,
        "department": "CSIRT",
        "active": True,
    },
    "malware_analyst": {
        "role": "malware_researcher",
        "clearance": 3,
        "department": "Research",
        "active": True,
    },
    "monitoring_tech": {
        "role": "monitoring",
        "clearance": 2,
        "department": "NOC",
        "active": True,
    },
    "customer_rep": {
        "role": "customer_service",
        "clearance": 1,
        "department": "Customer",
        "active": True,
    },
    "backup_service": {
        "role": "service_account",
        "clearance": 2,
        "department": "System",
        "active": False,
    },
}

RESOURCES: list[tuple[str, int]] = [
    ("incident_playbook", 4),
    ("malware_lab", 3),
    ("monitoring_dashboards", 2),
    ("customer_portal", 1),
    ("emergency_procedures", 4),
    ("service_desk", 1),
    ("reverse_engineering", 3),
    ("alert_systems", 2),
    ("escalation_matrix", 3),
    ("knowledge_base", 1),
]

SECURITY_LEVELS: tuple[str, ...] = (
    "Public Access",
    "Authorized",
    "Privileged",
    "Critical",
)

BLOCKED_USERS: set[str] = {
    "backup_service",
    "deactivated_svc",
    "policy_violation",
}


def check_access(username: str, resource_level: int) -> tuple[bool, str]:
    """Check whether a user is allowed to access a resource at a given level."""
    user = USERS.get(username)
    if user is None:
        return False, "User not found"
    if username in BLOCKED_USERS:
        return False, "User is blocked"
    if not user["active"]:
        return False, "Account inactive"
    if int(user["clearance"]) >= resource_level:
        return True, "OK"
    return False, "Insufficient clearance"


def run_task2() -> None:
    """Display resources with security levels and evaluate the access matrix."""
    print("\n" + "=" * 80)
    print("TASK 2: MULTI-LEVEL ACCESS CONTROL SYSTEM")
    print("=" * 80)

    print("\nSystem resources:")
    print(f"{'#':>2} | {'Resource Name':<24} | {'Security Level'}")
    print("-" * 52)
    for idx, (res_name, level) in enumerate(RESOURCES, start=1):
        level_name = SECURITY_LEVELS[level - 1]
        print(f"{idx:>2} | {res_name:<24} | {level_name} ({level})")

    print("\nAccess check results:")
    test_usernames = list(USERS.keys()) + ["unknown_guest"]
    for username in test_usernames:
        for res_name, level in RESOURCES:
            allowed, reason = check_access(username, level)
            if allowed:
                print(f"user={username} resource={res_name} -> ALLOW")
            else:
                print(f"user={username} resource={res_name} -> DENY ({reason})")


if __name__ == "__main__":
    run_task2()
