# Password Strength Checker

A dependency-free Python tool that scores password strength using length,
character variety, estimated entropy, and common weakness patterns.

## Features

- **0–100 score** with a rating from Very Weak to Very Strong
- **Interactive mode** with hidden input
- **One-shot CLI**, stdin, and JSON output for scripting
- **Common password detection**, including leet substitutions like `p@ssw0rd`
- **Pattern detection**: repeated runs (`aaa`), sequences (`abcd`, `1234`),
  keyboard walks (`qwer`), repeated blocks (`abcabc`), years, and dates
- Per-check pass/fail report and actionable suggestions

## Requirements

Python 3.6 or newer. No third-party packages.

## Usage

```bash
# Interactive (password input is hidden)
python3 password_strength_checker.py

# Check a single password
python3 password_strength_checker.py -p 'MyPassword123!'

# Read from stdin
echo 'hunter2' | python3 password_strength_checker.py

# JSON output
python3 password_strength_checker.py -p 'MyPassword123!' --json
```

## Example

```
==============================================================
 PASSWORD STRENGTH REPORT
==============================================================
 Length            : 11 characters
 Character classes : lowercase, uppercase, digits, symbols
 Character pool    : 94 possible symbols
 Unique characters : 10
 Estimated entropy : 72.1 bits
 Score             : 90/100 [##################..] Very Strong
==============================================================
 Checks
   [!!] Length is at least 12 characters (got 11)
   [OK] Includes lowercase letters
   [OK] Includes uppercase letters
   [OK] Includes numbers
   [OK] Includes symbols
   [OK] Is not a common password or dictionary word
   ...

 Suggestions
   - Make it longer: aim for at least 12 characters, ideally 16+.
```

## How scoring works

The base score combines:

- length: up to 32 points
- character variety (lowercase, uppercase, digits, symbols): up to 32 points
- estimated entropy: up to 45 points

Patterns subtract points, and hard caps apply to common passwords, very short
passwords, and short letterless passwords (such as dates). Ratings:

| Score  | Rating      |
|--------|-------------|
| 80–100 | Very Strong |
| 60–79  | Strong      |
| 40–59  | Fair        |
| 20–39  | Weak        |
| 0–19   | Very Weak   |

> This is a heuristic checker. It does not query breach databases; for
> production use, combine it with a service such as Have I Been Pwned.
