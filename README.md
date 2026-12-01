# Secure Online Password Manager

A Flask web app that stores credentials in an encrypted vault. Users register and
log in with a master password plus TOTP-based multi-factor authentication
(authenticator app). Built for CS/CYS 492 (Computer Security).

> **Demo project only. Do not store real credentials in it.** It has not had a
> professional security audit.

## How it works

- **Key derivation:** PBKDF2-HMAC-SHA256 (310,000 iterations, per-user random salt)
  derives three separate 256-bit keys from the master password: encryption, MAC,
  and authentication.
- **Login:** the auth key is hashed with bcrypt and stored. The master password and
  the encryption/MAC keys are never stored on disk.
- **MFA:** a TOTP secret (pyotp) is shared with the user's authenticator app through
  a QR code. Login requires the password and the 6-digit code.
- **Vault encryption:** AES-256-CBC with a fresh random IV per entry, then
  HMAC-SHA256 over IV + ciphertext (encrypt-then-MAC). The HMAC is verified before
  anything is decrypted, so tampered entries are rejected.
- **Web security:** parameterized SQL queries (SQL injection), Jinja2 auto-escaping
  (XSS), CSRF tokens (Flask-WTF), rate limiting (Flask-Limiter), and secure session
  cookies.
- **Storage:** SQLite (`instance/vault.db`), created automatically on first run.

## Files

| File | Purpose |
|------|---------|
| `app.py` | Flask routes: register, login, MFA, dashboard, add/reveal entries |
| `crypto_utils.py` | Key derivation, AES-CBC encryption, HMAC |
| `models.py` | SQLite schema and queries |
| `templates/` | HTML pages |

## Run locally

```bash
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. For local `http` testing you may need to set
`SESSION_COOKIE_SECURE=False` in `app.py`; keep it `True` when served over HTTPS.
Set `FLASK_SECRET_KEY` as an environment variable for any real deployment.

## Known limitations

- Encryption runs server-side, so the server briefly sees the master password and
  plaintext. Client-side encryption (Web Crypto API) is future work.
- The TOTP secret is stored unencrypted in the database.
- A TOTP code can be reused within its 30-second window.
- Derived keys are held in server memory, so they are lost on restart and the app
  needs a single worker process.

## AI usage disclosure

Claude (Anthropic) was used for design planning, code generation, debugging, and
writing test scripts.
