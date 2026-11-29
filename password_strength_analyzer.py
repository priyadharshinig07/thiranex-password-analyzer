"""
Password Strength Analyzer
--------------------------
Evaluates password strength, checks length/complexity/uniqueness,
suggests stronger alternatives, and (optionally) prevents reuse of
old passwords using a local SQLite database.

Concepts covered: password security, entropy estimation, hashing
(SHA-256 with salt) so plain-text passwords are never stored.

Usage:
    python password_strength_analyzer.py                # interactive
    python password_strength_analyzer.py --no-db        # skip reuse check
"""

import argparse
import hashlib
import math
import os
import secrets
import sqlite3
import string
import sys

DB_FILE = "password_history.db"
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "letmein",
    "admin", "welcome", "iloveyou", "password1", "111111", "monkey",
}


# ---------- Strength analysis ----------

def character_pool(password: str) -> int:
    """Size of the character set the password draws from."""
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    return pool


def entropy_bits(password: str) -> float:
    """Rough entropy estimate: length * log2(pool size)."""
    pool = character_pool(password)
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def analyze(password: str) -> dict:
    """Return a dict with checks, a score (0-100) and a rating."""
    checks = {
        "length >= 12": len(password) >= 12,
        "has lowercase": any(c.islower() for c in password),
        "has uppercase": any(c.isupper() for c in password),
        "has digit": any(c.isdigit() for c in password),
        "has symbol": any(c in string.punctuation for c in password),
        "not a common password": password.lower() not in COMMON_PASSWORDS,
        "no 3+ repeated chars": not _has_repeats(password, 3),
    }
    passed = sum(checks.values())
    entropy = entropy_bits(password)

    score = int(min(100, (passed / len(checks)) * 70 + min(entropy, 80) / 80 * 30))
    if score < 40:
        rating = "Weak"
    elif score < 70:
        rating = "Medium"
    else:
        rating = "Strong"

    return {
        "checks": checks,
        "entropy_bits": round(entropy, 1),
        "score": score,
        "rating": rating,
    }


def _has_repeats(password: str, n: int) -> bool:
    run = 1
    for i in range(1, len(password)):
        run = run + 1 if password[i] == password[i - 1] else 1
        if run >= n:
            return True
    return False


def suggest_strong_password(length: int = 16) -> str:
    """Generate a cryptographically random strong password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        result = analyze(candidate)
        if result["rating"] == "Strong":
            return candidate


# ---------- Reuse prevention (SQLite, hashed) ----------

def init_db(path: str = DB_FILE) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS history (
               user TEXT NOT NULL,
               salt TEXT NOT NULL,
               pw_hash TEXT NOT NULL
           )"""
    )
    conn.commit()
    return conn


def _hash(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()


def is_reused(conn: sqlite3.Connection, user: str, password: str) -> bool:
    rows = conn.execute(
        "SELECT salt, pw_hash FROM history WHERE user = ?", (user,)
    ).fetchall()
    return any(_hash(password, salt) == pw_hash for salt, pw_hash in rows)


def save_password(conn: sqlite3.Connection, user: str, password: str) -> None:
    salt = secrets.token_hex(16)
    conn.execute(
        "INSERT INTO history (user, salt, pw_hash) VALUES (?, ?, ?)",
        (user, salt, _hash(password, salt)),
    )
    conn.commit()


# ---------- CLI ----------

def print_report(password: str, result: dict) -> None:
    print("\n--- Password Analysis ---")
    for name, ok in result["checks"].items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"  Entropy : {result['entropy_bits']} bits")
    print(f"  Score   : {result['score']}/100")
    print(f"  Rating  : {result['rating']}")
    if result["rating"] != "Strong":
        print("\n  Suggested stronger alternative:")
        print(f"    {suggest_strong_password()}")
    print()


def main() -> None:
    parser = argparse.ArgumentParser(description="Password Strength Analyzer")
    parser.add_argument("--no-db", action="store_true", help="disable reuse check")
    args = parser.parse_args()

    conn = None if args.no_db else init_db()
    user = input("Username (for reuse check): ").strip() or "default"

    while True:
        password = input("\nEnter a password (blank to quit): ")
        if not password:
            break

        result = analyze(password)
        print_report(password, result)

        if conn is not None:
            if is_reused(conn, user, password):
                print("  WARNING: this password was used before. Choose a new one.")
            elif result["rating"] != "Weak":
                save_password(conn, user, password)
                print("  Saved to history (stored as a salted SHA-256 hash).")

    if conn is not None:
        conn.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
