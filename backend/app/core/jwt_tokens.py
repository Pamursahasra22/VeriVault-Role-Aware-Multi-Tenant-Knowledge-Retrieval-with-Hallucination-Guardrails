"""Strict RFC 7519 JWT access and refresh token signing and verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

from app.core.exceptions import AuthenticationError

JWT_ISSUER = "sentinelrag-api"
JWT_AUDIENCE = "sentinelrag-client"

_HMAC_DIGESTS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


@dataclass(frozen=True)
class AccessTokenClaims:
    user_id: uuid.UUID
    org_id: uuid.UUID
    role_id: uuid.UUID
    role_name: str
    is_org_admin: bool
    token_version: int
    jti: str
    exp: int


@dataclass(frozen=True)
class RefreshTokenClaims:
    user_id: uuid.UUID
    org_id: uuid.UUID
    family_id: str
    token_version: int
    jti: str
    exp: int


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _sign_jwt(payload: dict[str, Any], secret: str, algorithm: str) -> str:
    if algorithm not in _HMAC_DIGESTS:
        raise ValueError(f"Unsupported JWT algorithm: {algorithm}")
    if len(secret) < 32:
        raise ValueError("JWT secret must be at least 32 characters.")

    header = {"alg": algorithm, "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, _HMAC_DIGESTS[algorithm]).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def _verify_jwt(
    token: str,
    secret: str,
    expected_algorithm: str,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    if expected_algorithm not in _HMAC_DIGESTS:
        raise ValueError(f"Unsupported JWT algorithm: {expected_algorithm}")

    parts = token.split(".")
    if len(parts) != 3:
        raise AuthenticationError("Malformed authentication token.")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise AuthenticationError("Invalid token encoding.") from exc

    # Explicitly reject algorithm confusion and alg=none attacks
    if header.get("alg") != expected_algorithm or header.get("typ") != "JWT":
        raise AuthenticationError("Invalid token signature algorithm.")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(
        secret.encode("utf-8"), signing_input, _HMAC_DIGESTS[expected_algorithm]
    ).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise AuthenticationError("Invalid token signature.")

    current_ts = int(time.time()) if now is None else now
    exp = payload.get("exp")
    if not isinstance(exp, int) or current_ts >= exp:
        raise AuthenticationError("Authentication token has expired.")

    if payload.get("iss") != JWT_ISSUER or payload.get("aud") != JWT_AUDIENCE:
        raise AuthenticationError("Invalid token issuer or audience.")

    return payload


def create_access_token(
    *,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    role_id: uuid.UUID,
    role_name: str,
    is_org_admin: bool,
    token_version: int,
    secret: str,
    algorithm: str = "HS256",
    expire_minutes: int = 15,
    now: int | None = None,
) -> tuple[str, int]:
    """Create a short-lived signed JWT access token and return (token, expires_in_seconds)."""
    iat = int(time.time()) if now is None else now
    ttl_seconds = expire_minutes * 60
    payload = {
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "sub": str(user_id),
        "org_id": str(org_id),
        "role_id": str(role_id),
        "role_name": role_name,
        "is_admin": bool(is_org_admin),
        "tv": int(token_version),
        "iat": iat,
        "exp": iat + ttl_seconds,
    }
    return _sign_jwt(payload, secret, algorithm), ttl_seconds


def create_refresh_token(
    *,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    token_version: int,
    secret: str,
    algorithm: str = "HS256",
    expire_days: int = 7,
    family_id: str | None = None,
    now: int | None = None,
) -> tuple[str, str, str, int]:
    """Create a rotating JWT refresh token; returns (token, jti, family_id, ttl_seconds)."""
    iat = int(time.time()) if now is None else now
    ttl_seconds = expire_days * 86400
    jti = str(uuid.uuid4())
    active_family = family_id or str(uuid.uuid4())
    payload = {
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "type": "refresh",
        "jti": jti,
        "fam": active_family,
        "sub": str(user_id),
        "org_id": str(org_id),
        "tv": int(token_version),
        "iat": iat,
        "exp": iat + ttl_seconds,
    }
    return _sign_jwt(payload, secret, algorithm), jti, active_family, ttl_seconds


def decode_access_token(
    token: str,
    *,
    secret: str,
    algorithm: str = "HS256",
    now: int | None = None,
) -> AccessTokenClaims:
    """Verify and parse a JWT access token."""
    payload = _verify_jwt(token, secret, algorithm, now=now)
    if payload.get("type") != "access":
        raise AuthenticationError("Expected an access token.")
    try:
        return AccessTokenClaims(
            user_id=uuid.UUID(payload["sub"]),
            org_id=uuid.UUID(payload["org_id"]),
            role_id=uuid.UUID(payload["role_id"]),
            role_name=str(payload["role_name"]),
            is_org_admin=bool(payload["is_admin"]),
            token_version=int(payload["tv"]),
            jti=str(payload["jti"]),
            exp=int(payload["exp"]),
        )
    except Exception as exc:
        raise AuthenticationError("Malformed access token claims.") from exc


def decode_refresh_token(
    token: str,
    *,
    secret: str,
    algorithm: str = "HS256",
    now: int | None = None,
) -> RefreshTokenClaims:
    """Verify and parse a JWT refresh token."""
    payload = _verify_jwt(token, secret, algorithm, now=now)
    if payload.get("type") != "refresh":
        raise AuthenticationError("Expected a refresh token.")
    try:
        return RefreshTokenClaims(
            user_id=uuid.UUID(payload["sub"]),
            org_id=uuid.UUID(payload["org_id"]),
            family_id=str(payload["fam"]),
            token_version=int(payload["tv"]),
            jti=str(payload["jti"]),
            exp=int(payload["exp"]),
        )
    except Exception as exc:
        raise AuthenticationError("Malformed refresh token claims.") from exc
