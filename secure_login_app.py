"""
Secure Login System (Flask)
---------------------------
Features:
  * User registration and login with bcrypt-hashed passwords
  * Input validation (username and password rules)
  * SQL injection protection via parameterized queries
  * Session management with a logout feature

Setup (in the VS Code terminal):
    pip install flask bcrypt

Run:
    python secure_login_app.py
Then open http://127.0.0.1:5000 in your browser.
"""

import re
import secrets
import sqlite3

import bcrypt
from flask import Flask, flash, redirect, render_template_string, request, session, url_for

DB_FILE = "users.db"
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # signs session cookies


# ---------- Database ----------

def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS users (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   username TEXT UNIQUE NOT NULL,
                   password_hash BLOB NOT NULL
               )"""
        )


# ---------- Validation ----------

def validate_username(username: str):
    if not USERNAME_RE.match(username):
        return "Username must be 3-20 characters: letters, digits or underscore."
    return None


def validate_password(password: str):
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must contain at least one letter and one digit."
    return None


# ---------- Templates (kept in one file for easy submission) ----------

PAGE = """
<!doctype html>
<html><head><title>Secure Login</title>
<style>
  body { font-family: Arial, sans-serif; max-width: 420px; margin: 60px auto; padding: 0 16px; }
  input { width: 100%; padding: 8px; margin: 6px 0 12px; box-sizing: border-box; }
  button { padding: 10px 16px; background: #2563eb; color: #fff; border: none; border-radius: 4px; cursor: pointer; }
  .msg { padding: 8px; margin-bottom: 12px; border-radius: 4px; }
  .error { background: #fee2e2; color: #991b1b; }
  .ok { background: #dcfce7; color: #166534; }
  a { color: #2563eb; }
</style></head>
<body>
  {% with messages = get_flashed_messages(with_categories=true) %}
    {% for category, message in messages %}
      <div class="msg {{ category }}">{{ message }}</div>
    {% endfor %}
  {% endwith %}
  {{ body|safe }}
</body></html>
"""


def render(body_html: str):
    return render_template_string(PAGE, body=body_html)


# ---------- Routes ----------

@app.route("/")
def home():
    if "username" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = validate_username(username) or validate_password(password)
        if not error and password != confirm:
            error = "Passwords do not match."
        if error:
            flash(error, "error")
            return redirect(url_for("register"))

        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
        try:
            with get_db() as conn:
                # Parameterized query: user input is never built into the SQL string.
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, hashed),
                )
        except sqlite3.IntegrityError:
            flash("That username is already taken.", "error")
            return redirect(url_for("register"))

        flash("Account created. Please log in.", "ok")
        return redirect(url_for("login"))

    return render("""
      <h2>Register</h2>
      <form method="post">
        <label>Username</label><input name="username" required>
        <label>Password</label><input name="password" type="password" required>
        <label>Confirm password</label><input name="confirm" type="password" required>
        <button type="submit">Create account</button>
      </form>
      <p>Already have an account? <a href="{{ url_for('login') }}">Log in</a></p>
    """)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if validate_username(username) or not password:
            flash("Invalid username or password.", "error")
            return redirect(url_for("login"))

        with get_db() as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()

        # Same generic message whether the user is missing or the password is wrong.
        if row and bcrypt.checkpw(password.encode("utf-8"), row["password_hash"]):
            session.clear()
            session["username"] = username
            flash("Logged in successfully.", "ok")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")
        return redirect(url_for("login"))

    return render("""
      <h2>Log in</h2>
      <form method="post">
        <label>Username</label><input name="username" required>
        <label>Password</label><input name="password" type="password" required>
        <button type="submit">Log in</button>
      </form>
      <p>No account? <a href="{{ url_for('register') }}">Register</a></p>
    """)


@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        flash("Please log in to continue.", "error")
        return redirect(url_for("login"))
    return render_template_string(
        PAGE,
        body=render_template_string(
            """
            <h2>Welcome, {{ username }}</h2>
            <p>You are logged in.</p>
            <a href="{{ url_for('logout') }}">Log out</a>
            """,
            username=session["username"],
        ),
    )


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "ok")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=False)
