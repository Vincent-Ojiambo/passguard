"""PassGuard: Command-line password strength checker.

Ethical & Legal Notice:
    This tool is strictly for educational use and runs locally on your own
    machine. Never test, scan, or attack systems you do not own or have
    explicit written permission to test. Never enter real passwords during
    demos or screenshots.
"""

import getpass
from pathlib import Path

COMMON_PASSWORDS_FILE = Path(__file__).parent / "common_passwords.txt"
MAX_SCORE = 6


def check_length(pw: str) -> int:
    """Return 2 for 12+ chars, 1 for 8-11 chars, and 0 for fewer than 8."""
    if len(pw) >= 12:
        return 2
    if len(pw) >= 8:
        return 1
    return 0


def check_lowercase(pw: str) -> int:
    """Return 1 if the password contains at least one lowercase letter."""
    return 1 if any(c.islower() for c in pw) else 0


def check_uppercase(pw: str) -> int:
    """Return 1 if the password contains at least one uppercase letter."""
    return 1 if any(c.isupper() for c in pw) else 0


def check_digits(pw: str) -> int:
    """Return 1 if the password contains at least one digit."""
    return 1 if any(c.isdigit() for c in pw) else 0


def check_symbols(pw: str) -> int:
    """Return 1 if the password contains at least one symbol."""
    return 1 if any(not c.isalnum() and not c.isspace() for c in pw) else 0


def load_common_passwords(filepath: Path = COMMON_PASSWORDS_FILE) -> set[str]:
    """Load common passwords (lowercased) from a text file, one per line."""
    if not filepath.exists():
        return set()
    lines = filepath.read_text(encoding="utf-8").splitlines()
    return {line.strip().lower() for line in lines if line.strip() and not line.strip().startswith("#")}


def is_common_password(pw: str, common_passwords: set[str]) -> bool:
    """Return True if the password matches a known common password."""
    return pw.strip().lower() in common_passwords


def rate_password(score: int, is_common: bool = False) -> str:
    """Map a numeric score (0-6) to Weak, Medium, or Strong."""
    if is_common:
        return "Weak"
    if score <= 2:
        return "Weak"
    if score <= 4:
        return "Medium"
    return "Strong"


def evaluate_password(
    pw: str, common_passwords: set[str] | None = None
) -> dict[str, object]:
    """Evaluate a password and return its score, rating, common flag, and tips.

    The raw password is never included in the returned dictionary.
    """
    if common_passwords is None:
        common_passwords = load_common_passwords()

    length_score = check_length(pw)
    lower_score = check_lowercase(pw)
    upper_score = check_uppercase(pw)
    digit_score = check_digits(pw)
    symbol_score = check_symbols(pw)

    total_score = length_score + lower_score + upper_score + digit_score + symbol_score
    common = is_common_password(pw, common_passwords)
    rating = rate_password(total_score, is_common=common)

    tips: list[str] = []
    if common:
        tips.append("Avoid common passwords; choose something unique and unpredictable.")
    if length_score == 0:
        tips.append("Use at least 8 characters (12 or more is recommended).")
    elif length_score == 1:
        tips.append("Make your password at least 12 characters long for stronger protection.")
    if lower_score == 0:
        tips.append("Add at least one lowercase letter (a-z).")
    if upper_score == 0:
        tips.append("Add at least one uppercase letter (A-Z).")
    if digit_score == 0:
        tips.append("Add at least one digit (0-9).")
    if symbol_score == 0:
        tips.append("Add at least one symbol (e.g. !, @, #, $, %).")

    return {
        "score": total_score,
        "max_score": MAX_SCORE,
        "rating": rating,
        "is_common": common,
        "tips": tips,
    }


def main() -> None:
    """Prompt for a password without echoing it and display its strength report."""
    print("PassGuard - Password Strength Checker")
    print("Note: Input is hidden and never saved or printed.")
    print("-" * 45)

    pw = getpass.getpass("Enter a password to check: ")
    result = evaluate_password(pw)

    print()
    print(f"Strength: {result['rating']} (Score: {result['score']}/{result['max_score']})")
    if result["is_common"]:
        print("Warning: This password appears in the common passwords list.")

    tips: list[str] = result["tips"]  # type: ignore[assignment]
    if tips:
        print("\nTips to improve your password:")
        for tip in tips:
            print(f"  - {tip}")
    else:
        print("\nGreat job! Your password meets all strength rules.")


if __name__ == "__main__":
    main()
