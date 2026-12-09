"""Password policy validation, memory-hard password hashing, and cryptographic helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import InvalidHashError, VerifyMismatchError

    _ARGON2_AVAILABLE = True
    _argon2_hasher = _Argon2Hasher(
        time_cost=3,
        memory_cost=65536,  # 64 MiB
        parallelism=2,
        hash_len=32,
        salt_len=16,
    )
except ImportError:  # pragma: no cover - fallback for minimal test environments
    _ARGON2_AVAILABLE = False
    _argon2_hasher = None
    InvalidHashError = Exception  # type: ignore[misc, assignment]
    VerifyMismatchError = Exception  # type: ignore[misc, assignment]

ORG_SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")


def validate_password_strength(password: str) -> tuple[bool, list[str]]:
    """Enforce enterprise password policy (>= 12 chars, upper, lower, digit, symbol)."""
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if len(password) > 128:
        errors.append("Password must not exceed 128 characters.")
    if not any(ch.isupper() for ch in password):
        errors.append("Password must include at least one uppercase letter.")
    if not any(ch.islower() for ch in password):
        errors.append("Password must include at least one lowercase letter.")
    if not any(ch.isdigit() for ch in password):
        errors.append("Password must include at least one digit.")
    if not any(not ch.isalnum() for ch in password):
        errors.append("Password must include at least one special character.")
    return len(errors) == 0, errors


def normalize_org_slug(slug: str) -> str:
    """Normalize and validate an organization slug."""
    cleaned = slug.strip().lower()
    if not ORG_SLUG_PATTERN.match(cleaned):
        raise ValueError(
            "Organization slug must be 3-63 characters, lowercase alphanumeric with interior hyphens."
        )
    return cleaned


def _hash_scrypt(password: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = 16384, 8, 1
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"$scrypt$n={n},r={r},p={p}${salt_b64}${dk_b64}"


def _verify_scrypt(password: str, stored_hash: str) -> bool:
    try:
        parts = stored_hash.split("$")
        if len(parts) != 5 or parts[1] != "scrypt":
            return False
        params = dict(item.split("=", 1) for item in parts[2].split(","))
        n, r, p = int(params["n"]), int(params["r"]), int(params["p"])
        salt = base64.urlsafe_b64decode(parts[3].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id (or memory-hard scrypt if argon2 unavailable)."""
    if _ARGON2_AVAILABLE and _argon2_hasher is not None:
        return _argon2_hasher.hash(password)
    return _hash_scrypt(password)


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against its stored hash in constant time."""
    if not password or not stored_hash:
        return False
    if stored_hash.startswith("$argon2"):
        if not _ARGON2_AVAILABLE or _argon2_hasher is None:
            return False
        try:
            return bool(_argon2_hasher.verify(stored_hash, password))
        except (VerifyMismatchError, InvalidHashError):
            return False
    if stored_hash.startswith("$scrypt$"):
        return _verify_scrypt(password, stored_hash)
    return False


# Precomputed dummy hash used during login when an account does not exist,
# mitigating timing-based user enumeration attacks.
DUMMY_PASSWORD_HASH: str = hash_password("Dummy_Timing_Mitigation_Pass!2026")


def sha256_hex(value: str) -> str:
    """Compute a deterministic lowercase SHA-256 hex digest (used for refresh token JTIs)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
