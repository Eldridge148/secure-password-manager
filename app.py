"""
app.py

Main Flask application: registration, TOTP-based MFA login, session management,
and vault entry CRUD. This file wires together crypto_utils.py (crypto) and
models.py (storage).

Security controls demonstrated here:
  - CSRF protection          -> Flask-WTF CSRFProtect
  - Rate limiting            -> Flask-Limiter (brute-force mitigation on login)
  - XSS mitigation           -> Jinja2 auto-escaping (on by default, do not disable it)
  - SQL injection mitigation -> parameterized queries only (see models.py)
  - Secure session cookies   -> HttpOnly, SameSite, Secure (Secure requires HTTPS/Render)
"""

import os
import bcrypt
import pyotp
import qrcode
import io
import base64
from flask import Flask, request, render_template, redirect, url_for, session, flash
from flask_wtf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

import models
import crypto_utils

app = Flask(__name__)

# --- Secret key for session signing. In production, load from an environment
# variable set on Render — never hardcode a real secret key in source control. ---
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-me")

# --- Secure cookie flags ---
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,   # JS cannot read the session cookie (XSS mitigation)
    SESSION_COOKIE_SAMESITE="Lax",  # CSRF mitigation for cross-site requests
    SESSION_COOKIE_SECURE=True,     # cookie only sent over HTTPS (set False for local http testing)
)

csrf = CSRFProtect(app)

# --- Server-side key store ---
# The derived encryption/MAC keys are needed on every add/reveal request, but we
# must NOT put them in the Flask session: the default session is a signed (not
# encrypted) cookie, so the client could read them. Instead they live in server
# memory, keyed by user id, and are only usable by a fully authenticated session
# (password + TOTP). They are removed on logout. Tradeoff: keys vanish if the
# server restarts (user just logs in again), and this requires a single worker
# process (gunicorn --workers 1) because memory isn't shared across workers.
KEY_STORE = {}  # user_id -> (encryption_key, mac_key)

limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day"])

models.init_db()


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        master_password = request.form["password"]

        if models.get_user_by_username(username):
            flash("Username already taken.")
            return redirect(url_for("register"))

        salt = crypto_utils.generate_salt()
        _, _, auth_key = crypto_utils.derive_keys(master_password, salt)

        # Only the bcrypt hash of the auth_key is stored — never the password
        # itself, and never the raw derived key.
        auth_key_hash = bcrypt.hashpw(auth_key, bcrypt.gensalt()).decode()

        totp_secret = pyotp.random_base32()

        models.create_user(username, salt, auth_key_hash, totp_secret)

        # Show the user a QR code to scan into an authenticator app (Google
        # Authenticator, Authy, etc.) so they can complete MFA setup.
        uri = pyotp.totp.TOTP(totp_secret).provisioning_uri(name=username, issuer_name="SecureVault")
        qr_img = qrcode.make(uri)
        buf = io.BytesIO()
        qr_img.save(buf, format="PNG")
        qr_b64 = base64.b64encode(buf.getvalue()).decode()

        return render_template("register_success.html", qr_b64=qr_b64, totp_secret=totp_secret)

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")  # brute-force mitigation
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        user = models.get_user_by_username(username)
        if user is None:
            flash("Invalid username or password.")
            return redirect(url_for("login"))

        enc_key, mac_key, auth_key = crypto_utils.derive_keys(password, user["salt"])

        if not bcrypt.checkpw(auth_key, user["auth_key_hash"].encode()):
            flash("Invalid username or password.")
            return redirect(url_for("login"))

        # Password verified: hold the vault keys server-side. They are unusable
        # until TOTP also succeeds, because every vault route requires a full
        # session (session["user_id"]), which is only set in verify_mfa().
        KEY_STORE[user["id"]] = (enc_key, mac_key)

        # Password correct -> stash a pending login state and require TOTP
        # before establishing a full session. This enforces true MFA: knowing
        # the password alone is not sufficient to log in.
        session["pending_user_id"] = user["id"]
        session["pending_username"] = username
        return redirect(url_for("verify_mfa"))

    return render_template("login.html")


@app.route("/verify_mfa", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def verify_mfa():
    if "pending_user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form["totp_code"].strip()
        user = models.get_user_by_username(session["pending_username"])
        totp = pyotp.TOTP(user["totp_secret"])

        if totp.verify(code):
            # MFA passed -> promote pending session to a full authenticated session
            session.pop("pending_user_id")
            session.pop("pending_username")
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid authentication code.")
            return redirect(url_for("verify_mfa"))

    return render_template("verify_mfa.html")


def login_required(f):
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return wrapper


@app.route("/dashboard")
@login_required
def dashboard():
    entries = models.get_entries_for_user(session["user_id"])
    # NOTE: entries are NOT decrypted here — only site_name (unencrypted label)
    # is shown in the list. Decryption happens on-demand, e.g. a "reveal" action,
    # so plaintext credentials are never held in memory longer than necessary.
    return render_template("dashboard.html", entries=entries)


@app.route("/add_entry", methods=["POST"])
@login_required
def add_entry():
    site_name = request.form["site_name"].strip()
    secret = request.form["secret"]

    keys = KEY_STORE.get(session["user_id"])
    if keys is None or not site_name or not secret:
        # Keys missing (e.g. server restarted) -> force a fresh login
        flash("Session expired or missing fields. Please log in again.")
        return redirect(url_for("logout"))

    enc_key, mac_key = keys

    # AES-256-CBC with a fresh random IV, then HMAC-SHA256 over IV+ciphertext
    iv, ciphertext, tag = crypto_utils.encrypt_entry(secret, enc_key, mac_key)
    models.add_vault_entry(session["user_id"], site_name, iv, ciphertext, tag)

    flash("Entry saved (encrypted).")
    return redirect(url_for("dashboard"))


@app.route("/reveal/<int:entry_id>", methods=["POST"])
@login_required
def reveal(entry_id):
    keys = KEY_STORE.get(session["user_id"])
    if keys is None:
        flash("Session expired. Please log in again.")
        return redirect(url_for("logout"))
    enc_key, mac_key = keys

    # Look up the entry, scoped to the logged-in user so one user can never
    # request another user's entry by guessing ids (access control).
    entry = models.get_entry_for_user(entry_id, session["user_id"])
    if entry is None:
        flash("Entry not found.")
        return redirect(url_for("dashboard"))

    try:
        # HMAC is verified BEFORE decryption; tampering raises ValueError
        plaintext = crypto_utils.decrypt_entry(
            entry["iv"], entry["ciphertext"], entry["mac_tag"], enc_key, mac_key
        )
    except ValueError:
        flash(f"WARNING: '{entry['site_name']}' failed its integrity check and may have been tampered with.")
        return redirect(url_for("dashboard"))

    entries = models.get_entries_for_user(session["user_id"])
    return render_template(
        "dashboard.html", entries=entries,
        revealed_id=entry_id, revealed_secret=plaintext,
    )


@app.route("/logout")
def logout():
    # Drop the server-side keys so they don't linger in memory after logout
    uid = session.get("user_id") or session.get("pending_user_id")
    if uid is not None:
        KEY_STORE.pop(uid, None)
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    # debug=False for anything resembling production / Render deployment
    app.run(debug=True)
