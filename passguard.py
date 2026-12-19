"""PassGuard: Command-line password strength checker.

Ethical & Legal Notice:
    This tool is strictly for educational use and runs locally on your own
    machine. Never test, scan, or attack systems you do not own or have
    explicit written permission to test. Never enter real passwords during
    demos or screenshots.
"""

import getpass
import sys
import tkinter as tk
from pathlib import Path
from tkinter import ttk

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


def get_password_checks(pw: str) -> list[tuple[str, bool]]:
    """Return the individual rules shown in the desktop checklist."""
    return [
        ("At least 8 characters", check_length(pw) >= 1),
        ("12+ characters (bonus point)", check_length(pw) == 2),
        ("Lowercase letter", bool(check_lowercase(pw))),
        ("Uppercase letter", bool(check_uppercase(pw))),
        ("Number", bool(check_digits(pw))),
        ("Symbol", bool(check_symbols(pw))),
    ]


def main() -> None:
    """Prompt for a password without echoing it and display its strength report."""
    if "--gui" in sys.argv:
        launch_gui()
        return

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


def launch_gui() -> None:
    """Launch the Tkinter desktop interface."""
    root = tk.Tk()
    root.title("PassGuard")
    root.geometry("560x720")
    root.minsize(480, 640)
    root.configure(padx=26, pady=22, background="#f4f7fb")

    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TFrame", background="#f4f7fb")
    style.configure("TLabel", background="#f4f7fb", foreground="#344054", font=("Segoe UI", 10))
    style.configure("TCheckbutton", background="#f4f7fb", foreground="#344054")
    style.configure("Title.TLabel", background="#f4f7fb", foreground="#172b4d", font=("Segoe UI", 22, "bold"))
    style.configure("Subtitle.TLabel", background="#f4f7fb", foreground="#667085")
    style.configure("Section.TLabel", background="#f4f7fb", foreground="#344054", font=("Segoe UI", 10, "bold"))
    style.configure("Score.TLabel", background="#ffffff", foreground="#475467")
    style.configure("ChecklistRow.TFrame", background="#ffffff")
    style.configure("Check.TLabel", background="#ffffff", foreground="#344054")
    style.configure("CheckStatus.TLabel", background="#ffffff", foreground="#98a2b3", font=("Segoe UI", 9, "bold"))
    style.configure("CheckStatus.Pass.TLabel", background="#ffffff", foreground="#15803d", font=("Segoe UI", 9, "bold"))
    style.configure("CheckStatus.Missing.TLabel", background="#ffffff", foreground="#b42318", font=("Segoe UI", 9, "bold"))
    style.configure("CheckStatus.Bonus.TLabel", background="#ffffff", foreground="#b54708", font=("Segoe UI", 9, "bold"))
    style.configure("Card.TLabelframe", background="#ffffff", bordercolor="#e4e7ec", relief="solid")
    style.configure("Card.TLabelframe.Label", background="#ffffff", foreground="#344054", font=("Segoe UI", 10, "bold"))
    style.configure("Rating.TLabel", background="#ffffff", font=("Segoe UI", 16, "bold"))
    rating_colors = {
        "Weak": "#dc2626",
        "Medium": "#d97706",
        "Strong": "#16a34a",
    }
    for rating, color in rating_colors.items():
        style.configure(f"Rating.{rating}.TLabel", foreground=color)
        style.configure(
            f"{rating}.Horizontal.TProgressbar",
            background=color,
            troughcolor="#e5e7eb",
        )

    ttk.Label(root, text="PassGuard", style="Title.TLabel").pack(anchor="w")
    ttk.Label(
        root,
        text="Use a sample password. Checks run locally; input is never saved or printed.",
        style="Subtitle.TLabel",
        wraplength=460,
    ).pack(anchor="w", pady=(3, 18))

    input_frame = ttk.Frame(root)
    input_frame.pack(fill="x")

    ttk.Label(input_frame, text="Password", style="Section.TLabel").pack(anchor="w")
    password_var = tk.StringVar()
    password_entry = ttk.Entry(input_frame, textvariable=password_var, show="*", width=42)
    password_entry.pack(fill="x", ipady=7, pady=(7, 8))

    controls = ttk.Frame(input_frame)
    controls.pack(fill="x")
    show_password = tk.BooleanVar(value=False)

    def toggle_visibility() -> None:
        password_entry.configure(show="" if show_password.get() else "*")

    ttk.Checkbutton(
        controls,
        text="Show password",
        variable=show_password,
        command=toggle_visibility,
    ).pack(side="left")

    result_frame = ttk.LabelFrame(
        root, text="Strength", padding=(14, 10), style="Card.TLabelframe"
    )
    result_frame.pack(fill="x", pady=(16, 10))

    rating_var = tk.StringVar(value="Enter a sample password")
    rating_label = ttk.Label(result_frame, textvariable=rating_var, style="Rating.TLabel")
    rating_label.pack(anchor="w", padx=12, pady=(10, 4))

    score_var = tk.StringVar(value="Score: 0/6")
    ttk.Label(result_frame, textvariable=score_var, style="Score.TLabel").pack(anchor="w", padx=12)

    progress = ttk.Progressbar(
        result_frame,
        orient="horizontal",
        length=420,
        mode="determinate",
        maximum=MAX_SCORE,
    )
    progress.pack(fill="x", padx=12, pady=(8, 12))

    checks_frame = ttk.LabelFrame(
        root, text="Password checklist", padding=(14, 10), style="Card.TLabelframe"
    )
    checks_frame.pack(fill="x", pady=(0, 10))

    check_statuses: list[tuple[tk.StringVar, ttk.Label]] = []
    for label, _passed in get_password_checks(""):
        row = ttk.Frame(checks_frame, style="ChecklistRow.TFrame")
        row.pack(fill="x", pady=2)
        ttk.Label(row, text=label, style="Check.TLabel").pack(side="left")
        status = tk.StringVar(value="Waiting")
        status_label = ttk.Label(
            row, textvariable=status, style="CheckStatus.TLabel"
        )
        status_label.pack(side="right")
        check_statuses.append((status, status_label))

    tips_frame = ttk.LabelFrame(
        root, text="Tips to improve", padding=(14, 10), style="Card.TLabelframe"
    )
    tips_frame.pack(fill="both", expand=True)

    tips_text = tk.Text(
        tips_frame,
        height=7,
        wrap="word",
        relief="flat",
        background="#ffffff",
        foreground="#344054",
        insertbackground="#344054",
        padx=10,
        pady=8,
    )
    tips_text.pack(fill="both", expand=True)
    tips_text.configure(state="disabled")

    def update_checklist(password: str) -> None:
        for index, (_label, passed) in enumerate(get_password_checks(password)):
            status_var, status_label = check_statuses[index]
            if not password:
                status_var.set("Waiting")
            elif passed:
                status_var.set("Met")
            elif index == 1 and len(password) >= 8:
                status_var.set("Recommended")
            else:
                status_var.set("Missing")
            status = status_var.get()
            status_style = {
                "Met": "CheckStatus.Pass.TLabel",
                "Missing": "CheckStatus.Missing.TLabel",
                "Recommended": "CheckStatus.Bonus.TLabel",
            }.get(status, "CheckStatus.TLabel")
            status_label.configure(style=status_style)

    def set_tips(tips: list[str], empty_message: str = "- Great job! This password meets all rules.") -> None:
        tips_text.configure(state="normal")
        tips_text.delete("1.0", "end")
        if tips:
            tips_text.insert("end", "\n".join(f"- {tip}" for tip in tips))
        else:
            tips_text.insert("end", empty_message)
        tips_text.configure(state="disabled")

    def update_result(*_args: object) -> None:
        password = password_var.get()
        if not password:
            rating_var.set("Enter a sample password")
            rating_label.configure(style="Rating.TLabel")
            score_var.set("Score: 0/6")
            progress["value"] = 0
            progress.configure(style="Horizontal.TProgressbar")
            update_checklist("")
            set_tips([], "- Enter a sample password to see guidance.")
            return

        result = evaluate_password(password)
        score = int(result["score"])
        rating = str(result["rating"])
        tips = result["tips"]

        rating_var.set(rating)
        rating_label.configure(style=f"Rating.{rating}.TLabel")
        score_var.set(f"Score: {score}/{MAX_SCORE}")
        progress["value"] = score
        progress.configure(style=f"{rating}.Horizontal.TProgressbar")
        update_checklist(password)
        set_tips(tips if isinstance(tips, list) else [])

    def clear_password() -> None:
        password_var.set("")
        show_password.set(False)
        toggle_visibility()
        password_entry.focus_set()
        update_result()

    password_var.trace_add("write", update_result)

    buttons = ttk.Frame(root)
    buttons.pack(fill="x", pady=(12, 0))
    ttk.Button(buttons, text="Clear", command=clear_password).pack(side="right")

    password_entry.focus_set()
    update_result()
    root.mainloop()


if __name__ == "__main__":
    main()
