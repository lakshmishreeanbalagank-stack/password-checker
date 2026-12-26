"""Password Strength Checker
Rates a password as Weak, Medium or Strong and gives advice on how to improve it.
The password is read with getpass (hidden) and is never printed or saved.
"""
import getpass
import re

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "abc123", "letmein", "welcome", "admin",
    "iloveyou", "monkey", "dragon", "football", "111111", "000000",
}


def has_long_run(pw, run_length=4):
    """True if the same character repeats run_length or more times in a row."""
    return re.search(r"(.)\1{%d,}" % (run_length - 1), pw) is not None


def check_password(pw):
    """Return (score, label, advice_list). Score is 0-6."""
    score = 0
    advice = []

    # Rule 1: length
    if len(pw) >= 12:
        score += 1
    else:
        advice.append(f"Make it longer: it has {len(pw)} characters, use 12 or more.")

    # Rule 2-5: character types
    if re.search(r"[a-z]", pw):
        score += 1
    else:
        advice.append("Add lowercase letters (a-z).")
    if re.search(r"[A-Z]", pw):
        score += 1
    else:
        advice.append("Add uppercase letters (A-Z).")
    if re.search(r"\d", pw):
        score += 1
    else:
        advice.append("Add digits (0-9).")
    if re.search(r"[^A-Za-z0-9]", pw):
        score += 1
    else:
        advice.append("Add special characters (for example ! @ # $ % &).")

    # Rule 6: not common and no long runs
    is_common = pw.lower() in COMMON_PASSWORDS or \
        re.sub(r"\d+$", "", pw.lower()) in COMMON_PASSWORDS
    long_run = has_long_run(pw)
    if is_common:
        advice.append("This is a very common password (or a common word plus digits). Avoid it.")
    if long_run:
        advice.append("Avoid repeating the same character 4 or more times in a row.")
    if not is_common and not long_run:
        score += 1

    # Common passwords are always Weak, whatever else they contain
    if is_common or score <= 2:
        label = "Weak"
    elif score <= 4:
        label = "Medium"
    else:
        label = "Strong"
    # A Strong rating needs the length rule met too
    if label == "Strong" and (len(pw) < 12 or long_run):
        label = "Medium"

    return score, label, advice


def main():
    pw = getpass.getpass("Enter a password to check (input is hidden): ")
    score, label, advice = check_password(pw)
    print(f"\nScore: {score}/6")
    print(f"Rating: {label}")
    if advice:
        print("How to make it stronger:")
        for tip in advice:
            print(f" - {tip}")
    else:
        print("Great password! Nothing to improve.")


if __name__ == "__main__":
    main()
