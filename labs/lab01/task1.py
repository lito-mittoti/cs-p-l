"""Task 1 (Lab 1, Variant 7): Comprehensive password strength analyzer."""

import random
import string

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

BASE_PASSWORDS: list[str] = [
    "NetworkS3c!",
    "easy",
    "Firewa11@Pass",
    "anonymous",
    "Intrus10n#Detect",
    "sample",
    "Malwar3@Scan",
    "qwerty",
    "Vulnerab1l!ty",
    "common",
]

CRITERIA: dict[str, int | bool] = {
    "min_length": 9,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

FORBIDDEN_PASSWORDS: set[str] = {
    "easy",
    "anonymous",
    "sample",
    "qwerty",
    "common",
    "password",
}


def add_random_duplicates(
    passwords: list[str],
    count: int = 3,
    seed: int | None = None,
) -> tuple[list[str], list[int]]:
    """Generate random indices and append duplicate passwords to the list."""
    rng = random.Random(seed)
    extended = list(passwords)
    indices = [rng.randint(0, len(passwords) - 1) for _ in range(count)]
    for idx in indices:
        extended.append(passwords[idx])
    return extended, indices


def evaluate_password(
    password: str,
    all_passwords: list[str],
    criteria: dict[str, int | bool],
    forbidden: set[str],
) -> tuple[str, dict[str, bool]]:
    """Evaluate password strength according to Variant 7 criteria."""
    min_length = int(criteria["min_length"])
    has_lower = any(ch.islower() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_special = any(ch in string.punctuation for ch in password)
    is_unique = all_passwords.count(password) == 1

    checks = {
        "length_ok": len(password) >= min_length,
        "lower": has_lower,
        "upper": has_upper,
        "digit": has_digit,
        "special": has_special,
        "unique": is_unique,
    }

    if password.lower() in forbidden or len(password) < min_length:
        return "Forbidden", checks

    required_flags: list[bool] = []
    if criteria.get("require_digits"):
        required_flags.append(has_digit)
    if criteria.get("require_upper"):
        required_flags.append(has_upper)
    if criteria.get("require_special"):
        required_flags.append(has_special)

    all_required_met = all(required_flags)
    met_groups = sum([has_lower, has_upper, has_digit, has_special])

    if all_required_met:
        if len(password) >= min_length + 4 and is_unique:
            return "Very Strong", checks
        return "Strong", checks

    if met_groups >= 2:
        return "Medium", checks

    if met_groups >= 1:
        return "Weak", checks

    return "Forbidden", checks


def run_task1(seed: int | None = 7) -> None:
    """Run password strength analysis and print a formatted table."""
    print(f"Student: {STUDENT_NAME} | Group: {GROUP_NAME} | Variant: {VARIANT_NUMBER}")
    print("=" * 80)
    print("TASK 1: COMPREHENSIVE PASSWORD STRENGTH ANALYZER")
    print("=" * 80)

    passwords, dup_indices = add_random_duplicates(BASE_PASSWORDS, count=3, seed=seed)
    print(f"Random duplicate indices: {dup_indices}")
    print(
        f"Criteria: min_length={CRITERIA['min_length']}, "
        f"digits={CRITERIA['require_digits']}, "
        f"upper={CRITERIA['require_upper']}, "
        f"special={CRITERIA['require_special']}\n"
    )

    header = (
        f"{'#':>2} | {'Password':<18} | {'Len':>3} | {'Dig':>3} | "
        f"{'Upp':>3} | {'Spc':>3} | {'Unq':>3} | {'Strength Rating'}"
    )
    print(header)
    print("-" * len(header))

    for num, pwd in enumerate(passwords, start=1):
        rating, checks = evaluate_password(
            pwd,
            passwords,
            CRITERIA,
            FORBIDDEN_PASSWORDS,
        )
        print(
            f"{num:>2} | {pwd:<18} | {len(pwd):>3} | "
            f"{'Yes' if checks['digit'] else 'No':>3} | "
            f"{'Yes' if checks['upper'] else 'No':>3} | "
            f"{'Yes' if checks['special'] else 'No':>3} | "
            f"{'Yes' if checks['unique'] else 'No':>3} | {rating}"
        )


if __name__ == "__main__":
    run_task1()
