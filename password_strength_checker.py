#!/usr/bin/env python3
"""Password strength checker.

Scores a password from 0 to 100 using length, character variety, estimated
entropy, and common weakness patterns (repeated runs, sequences, keyboard
walks, dates, dictionary words, etc.).

Usage:
    python3 password_strength_checker.py                # interactive, hidden input
    python3 password_strength_checker.py -p 'hunter2'   # check one password
    echo 'hunter2' | python3 password_strength_checker.py
    python3 password_strength_checker.py -p 'hunter2' --json
"""

import argparse
import getpass
import json
import math
import os
import re
import string
import sys

# A small sample of the most commonly breached passwords.
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345",
    "1234", "111111", "1234567", "dragon", "123123", "baseball", "abc123",
    "football", "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop",
    "123321", "mustang", "1234567890", "michael", "654321", "pussy", "superman",
    "1qaz2wsx", "7777777", "fuckyou", "121212", "000000", "qazwsx", "123qwe",
    "killer", "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter",
    "buster", "soccer", "harley", "batman", "andrew", "tigger", "sunshine",
    "iloveyou", "fuckme", "2000", "charlie", "robert", "thomas", "hockey",
    "ranger", "daniel", "starwars", "klaster", "112233", "george", "computer",
    "michelle", "jessica", "pepper", "1111", "zxcvbn", "555555", "11111111",
    "131313", "freedom", "777777", "pass", "fuck", "maggie", "159753",
    "aaaaaa", "ginger", "princess", "joshua", "cheese", "amanda", "summer",
    "love", "ashley", "nicole", "chelsea", "biteme", "matthew", "access",
    "yankees", "987654321", "dallas", "austin", "thunder", "taylor", "matrix",
    "welcome", "admin", "login", "secret", "changeme", "root", "toor",
    "passw0rd", "password1", "password123", "admin123", "welcome1", "letmein1",
    "qwerty123", "qwerty1", "abc12345", "1q2w3e4r", "1q2w3e", "zaq12wsx",
    "dragon123", "monkey123", "sunshine1", "princess1", "football1", "iloveyou1",
    "winter", "spring", "autumn", "september", "october", "november", "december",
    "january", "february", "march", "april", "june", "july", "august",
}

# Frequent words checked even when embedded in a longer password.
COMMON_SUBSTRINGS = (
    "password", "qwerty", "letmein", "welcome", "iloveyou", "monkey",
    "dragon", "football", "baseball", "princess", "sunshine", "superman",
    "trustno1", "abc123", "mustang", "shadow", "master", "michael",
    "jennifer", "computer", "starwars", "whatever", "freedom", "admin",
    "login", "secret", "hunter", "soccer", "charlie", "summer", "winter",
)

KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
SEQUENCE_SOURCES = (string.ascii_lowercase, string.digits)
LEET_TRANSLATION = str.maketrans({
    "0": "o", "1": "i", "2": "z", "3": "e", "4": "a", "5": "s",
    "6": "g", "7": "t", "8": "b", "9": "g", "@": "a", "$": "s", "!": "i",
})

YEAR_RE = re.compile(r"(?:19\d{2}|20[0-2]\d)")
DATE_RE = re.compile(r"\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}")
REPEAT_RE = re.compile(r"((.)\2{2,})")

RATINGS = (
    (80, "Very Strong"),
    (60, "Strong"),
    (40, "Fair"),
    (20, "Weak"),
    (0, "Very Weak"),
)
RATING_COLORS = {
    "Very Weak": "1;91",
    "Weak": "91",
    "Fair": "93",
    "Strong": "92",
    "Very Strong": "1;92",
}
USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def rating_for(score):
    for threshold, label in RATINGS:
        if score >= threshold:
            return label
    return "Very Weak"


def find_common_password(password):
    """Return the matching common word/password, or None."""
    low = password.lower()
    leet = low.translate(LEET_TRANSLATION)

    candidates = {
        low,
        re.sub(r"[^a-z]", "", low),
        re.sub(r"[^a-z]", "", leet),
        re.sub(r"[0-9]+$", "", low),
    }
    for candidate in candidates:
        if candidate and candidate in COMMON_PASSWORDS:
            return candidate

    haystacks = (re.sub(r"[^a-z]", "", low), re.sub(r"[^a-z]", "", leet))
    for word in COMMON_SUBSTRINGS:
        if any(word in haystack for haystack in haystacks):
            return word
    return None


def find_source_run(password, sources, min_length=4):
    """Find the longest run (>= min_length) contained in any source string.

    Checks forward and reversed sources, e.g. "abcd" and "dcba", or
    "qwer" on a keyboard row. Returns (run, length) or None.
    """
    low = password.lower()
    best = None
    for source in sources:
        for variant in (source, source[::-1]):
            for start in range(len(variant)):
                for end in range(start + min_length, len(variant) + 1):
                    run = variant[start:end]
                    if run in low:
                        if best is None or len(run) > best[1]:
                            best = (run, len(run))
                    else:
                        break
    return best


def find_periodic_block(password):
    """Detect a password made of a repeated block, e.g. 'abcabcabc'."""
    n = len(password)
    if n < 6:
        return None
    for period in range(2, n // 2 + 1):
        if n % period == 0 and password == password[:period] * (n // period):
            return password[:period]
    return None


def analyze(password):
    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation or c.isspace() for c in password)
    has_other = any(ord(c) > 127 for c in password)

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += len(string.punctuation)
    if has_other:
        pool += 100

    classes = [name for name, present in (
        ("lowercase", has_lower),
        ("uppercase", has_upper),
        ("digits", has_digit),
        ("symbols", has_symbol),
        ("other", has_other),
    ) if present]
    class_count = len(classes)
    entropy = length * math.log2(pool) if pool else 0.0

    common = find_common_password(password)
    repeat_match = REPEAT_RE.search(password)
    repeated = repeat_match.group(1) if repeat_match else None
    repeated_len = len(repeated) if repeated else 0
    sequence = find_source_run(password, SEQUENCE_SOURCES)
    keyboard = find_source_run(password, KEYBOARD_ROWS)
    periodic = find_periodic_block(password)
    date_match = DATE_RE.search(password)
    year_match = YEAR_RE.search(password)

    # Base score: length (max 32) + variety (max 32) + entropy (max 45).
    score = (
        min(length, 16) * 2
        + min(class_count, 4) * 8
        + min(entropy, 90) * 0.5
    )

    penalties = 0
    if repeated:
        penalties += min(10 + 5 * (repeated_len - 3), 60)
    if periodic:
        penalties += 15
    if sequence:
        penalties += min(10 + 5 * (sequence[1] - 4), 45)
    if keyboard:
        penalties += min(10 + 5 * (keyboard[1] - 4), 45)
    if date_match:
        penalties += 15
    elif year_match:
        penalties += 10

    score -= penalties

    caps = [100]
    if common:
        caps.append(5)
    if length < 6:
        caps.append(15)
    elif length < 8:
        caps.append(30)
    if not any(c.isalpha() for c in password) and length < 16:
        caps.append(35)
    if periodic:
        caps.append(40)
    score = int(round(max(0.0, min(score, min(caps)))))

    checks = [
        {"name": f"Length is at least 12 characters (got {length})",
         "passed": length >= 12},
        {"name": "Includes lowercase letters", "passed": has_lower},
        {"name": "Includes uppercase letters", "passed": has_upper},
        {"name": "Includes numbers", "passed": has_digit},
        {"name": "Includes symbols", "passed": has_symbol},
        {"name": "Is not a common password or dictionary word",
         "passed": common is None},
        {"name": "Has no character repeated 3+ times in a row",
         "passed": repeated is None},
        {"name": "Has no sequential runs (e.g. abcd, 1234)",
         "passed": sequence is None},
        {"name": "Has no keyboard patterns (e.g. qwer, asdf)",
         "passed": keyboard is None},
        {"name": "Has no repeated blocks (e.g. abcabc)",
         "passed": periodic is None},
        {"name": "Contains no years or dates",
         "passed": date_match is None and year_match is None},
        {"name": "Estimated entropy is at least 50 bits",
         "passed": entropy >= 50},
    ]

    suggestions = []
    if common:
        suggestions.append(
            f"Avoid common passwords and words like '{common}', including "
            "simple substitutions such as p@ssw0rd."
        )
    if length < 12:
        suggestions.append(
            "Make it longer: aim for at least 12 characters, ideally 16+."
        )
    if not has_lower or not has_upper:
        suggestions.append("Mix uppercase and lowercase letters.")
    if not has_digit:
        suggestions.append("Add numbers.")
    if not has_symbol:
        suggestions.append("Add symbols (e.g. !, #, %, ?).")
    if repeated:
        suggestions.append("Avoid repeating the same character many times.")
    if sequence or keyboard:
        suggestions.append(
            "Avoid sequential runs and keyboard patterns; they are easy to guess."
        )
    if periodic:
        suggestions.append("Avoid building the password from repeated blocks.")
    if date_match or year_match:
        suggestions.append("Avoid years, dates, and other personal information.")
    if not suggestions:
        suggestions.append(
            "Looks good. Store it in a password manager and enable MFA."
        )

    return {
        "length": length,
        "classes": classes,
        "pool": pool,
        "unique": len(set(password)),
        "entropy": entropy,
        "score": score,
        "rating": rating_for(score),
        "checks": checks,
        "suggestions": suggestions,
        "patterns": {
            "common": common,
            "repeated_run": repeated,
            "sequence": sequence[0] if sequence else None,
            "keyboard": keyboard[0] if keyboard else None,
            "periodic": periodic,
            "date": date_match.group(0) if date_match else None,
            "year": year_match.group(0) if year_match else None,
        },
    }


def progress_bar(score, width=20):
    filled = round(score / 100 * width)
    return "[" + "#" * filled + "." * (width - filled) + "]"


def print_report(result):
    rating = paint(result["rating"], RATING_COLORS[result["rating"]])
    classes = ", ".join(result["classes"]) or "none"

    print()
    print("=" * 62)
    print(" PASSWORD STRENGTH REPORT")
    print("=" * 62)
    print(f" Length            : {result['length']} characters")
    print(f" Character classes : {classes}")
    print(f" Character pool    : {result['pool']} possible symbols")
    print(f" Unique characters : {result['unique']}")
    print(f" Estimated entropy : {result['entropy']:.1f} bits")
    print(f" Score             : {result['score']}/100 "
          f"{progress_bar(result['score'])} {rating}")
    print("=" * 62)

    print(" Checks")
    for check in result["checks"]:
        mark = paint("[OK]", "92") if check["passed"] else paint("[!!]", "91")
        print(f"   {mark} {check['name']}")

    print()
    print(" Suggestions")
    for suggestion in result["suggestions"]:
        print(f"   - {suggestion}")
    print()


def interactive():
    print("Password Strength Checker — input is hidden. Type 'q' to quit.")
    while True:
        try:
            password = getpass.getpass("Password: ")
        except (KeyboardInterrupt, EOFError):
            print()
            return 0
        if password.lower() in {"q", "quit", "exit"}:
            return 0
        if not password:
            print("  (empty password, try again)\n")
            continue
        print_report(analyze(password))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check password strength with entropy and pattern heuristics."
    )
    parser.add_argument("-p", "--password", help="password to check")
    parser.add_argument("--json", action="store_true",
                        help="output results as JSON")
    args = parser.parse_args(argv)

    if args.password is not None:
        password = args.password
    elif not sys.stdin.isatty():
        password = sys.stdin.readline().rstrip("\n")
    else:
        return interactive()

    if not password:
        print("Error: no password provided.", file=sys.stderr)
        return 2

    result = analyze(password)
    if args.json:
        print(json.dumps({**result, "entropy": round(result["entropy"], 1)},
                         indent=2))
    else:
        print_report(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
