"""
crypto_utils.py

Core cryptographic operations for the password manager vault.

Design:
- PBKDF2-HMAC-SHA256 derives THREE separate keys from the master password:
    1. encryption key  -> used only for AES-256-CBC
    2. MAC key         -> used only for HMAC-SHA256 (integrity)
    3. authentication key -> used only for server-side login verification (hashed with bcrypt)
  Using separate keys (key separation) means a compromise of one key's use case
  (e.g. an oracle attack on decryption) does not help an attacker forge MACs
  or impersonate the user at login.

- Encrypt-then-MAC: we encrypt first, then compute the HMAC over the IV + ciphertext.
  On decrypt, we verify the HMAC BEFORE attempting decryption. This prevents an
  attacker from tampering with ciphertext and feeding a modified blob into the
  AES decryption routine (which could leak information via padding-oracle style
  timing/error differences). Verify-then-decrypt is the safer order.

- AES-256-CBC requires a random, unpredictable IV per message. Reusing an IV
  with the same key leaks information about plaintext equality/patterns, so a
  fresh os.urandom(16) IV is generated for every single vault entry.
"""

import os
import hashlib
import hmac as hmac_module
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

# ---- PBKDF2 parameters ----
PBKDF2_ITERATIONS = 310_000  # OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256
KEY_LEN = 32  # 32 bytes = 256 bits per derived key


def derive_keys(master_password: str, salt: bytes):
    """
    Derive three independent 256-bit keys from the master password + salt.
    Returns (encryption_key, mac_key, auth_key) as bytes.
    """
    # Derive one large key material block, then split it into three keys.
    # This is a common, safe pattern: derive len*3 bytes in one PBKDF2 call
    # using domain-separated info baked into the password via concatenation,
    # OR simpler/clearer for a class project: run PBKDF2 three times with
    # distinct "purpose" labels appended to the salt so each key is
    # cryptographically independent.
    encryption_key = hashlib.pbkdf2_hmac(
        "sha256", master_password.encode(), salt + b"enc", PBKDF2_ITERATIONS, dklen=KEY_LEN
    )
    mac_key = hashlib.pbkdf2_hmac(
        "sha256", master_password.encode(), salt + b"mac", PBKDF2_ITERATIONS, dklen=KEY_LEN
    )
    auth_key = hashlib.pbkdf2_hmac(
        "sha256", master_password.encode(), salt + b"auth", PBKDF2_ITERATIONS, dklen=KEY_LEN
    )
    return encryption_key, mac_key, auth_key


def generate_salt() -> bytes:
    """16 random bytes, stored per-user alongside their account."""
    return os.urandom(16)


def encrypt_entry(plaintext: str, encryption_key: bytes, mac_key: bytes):
    """
    Encrypt a single vault entry (e.g. a password/credential string).
    Returns (iv, ciphertext, tag) all as bytes, ready to store in SQLite (as BLOBs).
    """
    iv = os.urandom(16)  # random IV per entry — critical for CBC security

    # PKCS7 pad the plaintext to the AES block size (16 bytes)
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded_data = padder.update(plaintext.encode()) + padder.finalize()

    cipher = Cipher(algorithms.AES(encryption_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # Encrypt-then-MAC: compute HMAC over IV + ciphertext
    tag = hmac_module.new(mac_key, iv + ciphertext, hashlib.sha256).digest()

    return iv, ciphertext, tag


def decrypt_entry(iv: bytes, ciphertext: bytes, tag: bytes, encryption_key: bytes, mac_key: bytes) -> str:
    """
    Verify integrity (HMAC) BEFORE decrypting. Raises ValueError on tamper detection.
    """
    expected_tag = hmac_module.new(mac_key, iv + ciphertext, hashlib.sha256).digest()

    # Constant-time comparison prevents timing attacks on the MAC check
    if not hmac_module.compare_digest(expected_tag, tag):
        raise ValueError("Integrity check failed — entry may have been tampered with.")

    cipher = Cipher(algorithms.AES(encryption_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

    return plaintext.decode()
