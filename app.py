import os
import secrets
import string
import base64

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

from database import get_connection, create_tables

from encryption import (
    derive_key,
    encrypt_password,
    decrypt_password,
    hash_master_password
)

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("Set the FLASK_SECRET_KEY environment variable.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)


def get_user():
    conn = get_connection()
    user = conn.execute(
        "SELECT * FROM users WHERE id = 1"
    ).fetchone()
    conn.close()
    return user


def get_encryption_key():
    key = session.get("encryption_key")

    if not key:
        return None

    return key.encode()


@app.route("/")
def index():
    if get_user():
        if session.get("encryption_key"):
            return redirect(url_for("dashboard"))

        return redirect(url_for("login"))

    return render_template("index.html")


@app.route("/setup", methods=["POST"])
def setup():
    if get_user():
        flash("Password manager is already configured.", "error")
        return redirect(url_for("login"))

    password = request.form.get("master_password", "")

    if len(password) < 12:
        flash("Master password must be at least 12 characters.", "error")
        return redirect(url_for("index"))

    salt = os.urandom(16)
    encryption_salt = os.urandom(16)

    password_hash = hash_master_password(password, salt)

    conn = get_connection()

    conn.execute(
        """INSERT INTO users
        (id, password_hash, salt, encryption_salt)
        VALUES (1, ?, ?, ?)""",
        (
            password_hash,
            base64.b64encode(salt).decode(),
            base64.b64encode(encryption_salt).decode()
        )
    )

    conn.commit()
    conn.close()

    key = derive_key(password, encryption_salt)

    session.clear()
    session["encryption_key"] = key.decode()

    flash("Your password vault has been created!", "success")

    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    user = get_user()

    if not user:
        return redirect(url_for("index"))

    password = request.form.get("master_password", "")

    salt = base64.b64decode(user["salt"])
    encryption_salt = base64.b64decode(user["encryption_salt"])

    password_hash = hash_master_password(password, salt)

    if not secrets.compare_digest(
        password_hash,
        user["password_hash"]
    ):
        flash("Incorrect master password.", "error")
        return redirect(url_for("login"))

    key = derive_key(password, encryption_salt)

    session.clear()
    session["encryption_key"] = key.decode()

    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    key = get_encryption_key()

    if not key:
        return redirect(url_for("login"))

    conn = get_connection()

    passwords = conn.execute(
        "SELECT * FROM passwords ORDER BY website"
    ).fetchall()

    conn.close()

    accounts = []

    for item in passwords:
        accounts.append({
            "id": item["id"],
            "website": item["website"],
            "username": item["username"],
            "password": decrypt_password(
                item["encrypted_password"], key
            )
        })

    return render_template(
        "dashboard.html",
        accounts=accounts
    )


@app.route("/add", methods=["POST"])
def add_password():
    key = get_encryption_key()

    if not key:
        return redirect(url_for("login"))

    website = request.form.get("website", "").strip()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not website or not username or not password:
        flash("All fields are required.", "error")
        return redirect(url_for("dashboard"))

    encrypted = encrypt_password(password, key)

    conn = get_connection()

    conn.execute(
        """INSERT INTO passwords
        (website, username, encrypted_password)
        VALUES (?, ?, ?)""",
        (website, username, encrypted)
    )

    conn.commit()
    conn.close()

    flash("Password saved successfully!", "success")

    return redirect(url_for("dashboard"))


@app.route("/delete/<int:password_id>", methods=["POST"])
def delete_password(password_id):
    if not get_encryption_key():
        return redirect(url_for("login"))

    conn = get_connection()

    conn.execute(
        "DELETE FROM passwords WHERE id = ?",
        (password_id,)
    )

    conn.commit()
    conn.close()

    flash("Password deleted successfully!", "success")

    return redirect(url_for("dashboard"))


@app.route("/generate")
def generate_password():
    if not get_encryption_key():
        return redirect(url_for("login"))

    characters = string.ascii_letters + string.digits + "!@#$%^&*"

    password = "".join(
        secrets.choice(characters) for _ in range(20)
    )

    return {"password": password}


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    create_tables()
    app.run(debug=True)