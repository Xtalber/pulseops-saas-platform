"""PBKDF2-HMAC password hashing and signed HMAC session tokens."""
import hashlib
import hmac
import os
import time

SECRET_KEY = os.getenv("PULSEOPS_SECRET", "dev-secret-change-in-prod")


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}:{dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt_hex, dk_hex = stored.split(":")
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000)
    return hmac.compare_digest(dk.hex(), dk_hex)


def issue_token(tenant_id: str, username: str, role: str) -> str:
    payload = f"{tenant_id}|{username}|{role}|{int(time.time())}"
    sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def verify_token(token: str) -> dict | None:
    parts = token.split("|")
    if len(parts) != 5:
        return None
    payload = "|".join(parts[:4])
    expected = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, parts[4]):
        return None
    return {"tenant_id": parts[0], "username": parts[1], "role": parts[2]}
