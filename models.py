"""
models.py

SQLite schema and data-access helpers.

Tables:
  users
    - id
    - username (unique)
    - salt            (BLOB) - per-user PBKDF2 salt
    - auth_key_hash    (TEXT) - bcrypt hash of the derived auth_key (never the raw password)
    - totp_secret      (TEXT) - base32 secret for TOTP MFA (pyotp)

  vault_entries
    - id
    - user_id         (FK -> users.id)
    - site_name       (TEXT) - label shown to the user, NOT encrypted (needed to list entries)
    - iv              (BLOB)
    - ciphertext      (BLOB)
    - mac_tag         (BLOB)

All credential data (site username/password) is stored ONLY as iv+ciphertext+mac_tag.
Parameterized queries are used everywhere to prevent SQL injection.
"""

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "instance", "vault.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            salt BLOB NOT NULL,
            auth_key_hash TEXT NOT NULL,
            totp_secret TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT
        );

        CREATE TABLE IF NOT EXISTS vault_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            site_name TEXT NOT NULL,
            iv BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            mac_tag BLOB NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """
    )
    conn.commit()
    conn.close()


# ---- User helpers (all parameterized -> SQL injection safe) ----

def create_user(username: str, salt: bytes, auth_key_hash: str, totp_secret: str):
    conn = get_db()
    conn.execute(
        "INSERT INTO users (username, salt, auth_key_hash, totp_secret) VALUES (?, ?, ?, ?)",
        (username, salt, auth_key_hash, totp_secret),
    )
    conn.commit()
    conn.close()


def get_user_by_username(username: str):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    return row


# ---- Vault entry helpers ----

def add_vault_entry(user_id: int, site_name: str, iv: bytes, ciphertext: bytes, mac_tag: bytes):
    conn = get_db()
    conn.execute(
        "INSERT INTO vault_entries (user_id, site_name, iv, ciphertext, mac_tag) VALUES (?, ?, ?, ?, ?)",
        (user_id, site_name, iv, ciphertext, mac_tag),
    )
    conn.commit()
    conn.close()


def get_entry_for_user(entry_id: int, user_id: int):
    # Filtering by BOTH entry id and user id enforces that users can only
    # ever read their own entries.
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM vault_entries WHERE id = ? AND user_id = ?", (entry_id, user_id)
    ).fetchone()
    conn.close()
    return row


def get_entries_for_user(user_id: int):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM vault_entries WHERE user_id = ?", (user_id,)
    ).fetchall()
    conn.close()
    return rows
