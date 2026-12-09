"""Zero-dependency environment configuration parser and security validator.

Used during startup, CI checks, and Phase 2 environment verification to catch
missing secrets, weak JWT keys, invalid guardrail thresholds, or insecure
database role configurations before the application boots.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

REQUIRED_ENV_KEYS: tuple[str, ...] = (
    "APP_NAME",
    "APP_ENV",
    "POSTGRES_DB",
    "POSTGRES_ADMIN_USER",
    "POSTGRES_ADMIN_PASSWORD",
    "POSTGRES_APP_USER",
    "POSTGRES_APP_PASSWORD",
    "DATABASE_ADMIN_URL",
    "DATABASE_APP_URL",
    "REDIS_URL",
    "JWT_SECRET_KEY",
    "JWT_ALGORITHM",
    "ACCESS_TOKEN_EXPIRE_MINUTES",
    "REFRESH_TOKEN_EXPIRE_DAYS",
    "MAX_UPLOAD_FILE_SIZE_MB",
    "EMBEDDING_MODEL_NAME",
    "EMBEDDING_DIMENSION",
    "OLLAMA_BASE_URL",
    "LLM_MODEL_NAME",
    "NLI_MODEL_NAME",
    "MIN_RETRIEVAL_SIMILARITY",
    "MIN_FAITHFULNESS_SCORE",
    "MAX_CONTRADICTION_PROBABILITY",
    "MIN_ENTAILMENT_PROBABILITY",
    "MAX_REGENERATION_ATTEMPTS",
)

ALLOWED_ENVIRONMENTS = {"development", "staging", "production"}
ALLOWED_JWT_ALGORITHMS = {"HS256", "HS384", "HS512"}


@dataclass(frozen=True)
class ValidationReport:
    """Result of validating an environment configuration mapping."""

    is_valid: bool
    errors: tuple[str, ...]
    warnings: tuple[str, ...]


def parse_env_file(env_path: Path) -> dict[str, str]:
    """Parse a KEY=VALUE .env file while ignoring comments and blank lines."""
    values: dict[str, str] = {}
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        value = raw_value.strip()

        if value and value[0] in {"'", '"'}:
            quote = value[0]
            end_quote = value.find(quote, 1)
            if end_quote != -1:
                value = value[1:end_quote]
        else:
            # Strip inline comments from unquoted values
            if " #" in value:
                value = value.split(" #", 1)[0].strip()

        values[key] = value
    return values


def _validate_probability(env: Mapping[str, str], key: str, errors: list[str]) -> None:
    raw = env.get(key, "")
    try:
        parsed = float(raw)
    except ValueError:
        errors.append(f"{key} must be a valid float between 0.0 and 1.0 (got '{raw}').")
        return
    if not (0.0 <= parsed <= 1.0):
        errors.append(f"{key} must be between 0.0 and 1.0 (got {parsed}).")


def _validate_positive_int(env: Mapping[str, str], key: str, errors: list[str]) -> None:
    raw = env.get(key, "")
    try:
        parsed = int(raw)
    except ValueError:
        errors.append(f"{key} must be a positive integer (got '{raw}').")
        return
    if parsed <= 0:
        errors.append(f"{key} must be greater than 0 (got {parsed}).")


def _validate_url_scheme(
    env: Mapping[str, str], key: str, allowed_schemes: set[str], errors: list[str]
) -> None:
    raw = env.get(key, "")
    parsed = urlparse(raw)
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        errors.append(
            f"{key} must use one of {sorted(allowed_schemes)} with a valid host (got '{raw}')."
        )


def validate_environment(
    env: Mapping[str, str], *, allow_placeholders: bool = False
) -> ValidationReport:
    """Validate required keys, security invariants, URLs, and guardrail thresholds."""
    errors: list[str] = []
    warnings: list[str] = []

    for key in REQUIRED_ENV_KEYS:
        if not env.get(key, "").strip():
            errors.append(f"Missing required environment variable: {key}")

    if errors:
        return ValidationReport(is_valid=False, errors=tuple(errors), warnings=tuple(warnings))

    app_env = env["APP_ENV"].lower()
    if app_env not in ALLOWED_ENVIRONMENTS:
        errors.append(f"APP_ENV must be one of {sorted(ALLOWED_ENVIRONMENTS)} (got '{app_env}').")

    # Critical RLS invariant: runtime app DB role must never equal admin superuser
    if env["POSTGRES_APP_USER"] == env["POSTGRES_ADMIN_USER"]:
        errors.append(
            "POSTGRES_APP_USER must differ from POSTGRES_ADMIN_USER to enforce PostgreSQL RLS."
        )

    # JWT secret strength
    jwt_secret = env["JWT_SECRET_KEY"]
    if len(jwt_secret) < 32:
        errors.append("JWT_SECRET_KEY must be at least 32 characters long.")

    if env["JWT_ALGORITHM"] not in ALLOWED_JWT_ALGORITHMS:
        errors.append(
            f"JWT_ALGORITHM must be one of {sorted(ALLOWED_JWT_ALGORITHMS)} "
            f"(got '{env['JWT_ALGORITHM']}')."
        )

    # Check placeholder secrets in real runtime environments
    secret_keys = (
        "POSTGRES_ADMIN_PASSWORD",
        "POSTGRES_APP_PASSWORD",
        "REDIS_PASSWORD",
        "JWT_SECRET_KEY",
    )
    for skey in secret_keys:
        if "CHANGE_ME" in env[skey]:
            msg = f"{skey} still contains a CHANGE_ME placeholder."
            if allow_placeholders:
                warnings.append(msg)
            else:
                errors.append(msg)

    # Validate connection URLs
    _validate_url_scheme(
        env,
        "DATABASE_ADMIN_URL",
        {"postgresql", "postgresql+asyncpg", "postgresql+psycopg"},
        errors,
    )
    _validate_url_scheme(
        env,
        "DATABASE_APP_URL",
        {"postgresql", "postgresql+asyncpg", "postgresql+psycopg"},
        errors,
    )
    _validate_url_scheme(env, "REDIS_URL", {"redis", "rediss"}, errors)
    _validate_url_scheme(env, "OLLAMA_BASE_URL", {"http", "https"}, errors)

    # Validate numeric limits and AI thresholds
    _validate_positive_int(env, "ACCESS_TOKEN_EXPIRE_MINUTES", errors)
    _validate_positive_int(env, "REFRESH_TOKEN_EXPIRE_DAYS", errors)
    _validate_positive_int(env, "MAX_UPLOAD_FILE_SIZE_MB", errors)
    _validate_positive_int(env, "EMBEDDING_DIMENSION", errors)
    _validate_positive_int(env, "MAX_REGENERATION_ATTEMPTS", errors)

    _validate_probability(env, "MIN_RETRIEVAL_SIMILARITY", errors)
    _validate_probability(env, "MIN_FAITHFULNESS_SCORE", errors)
    _validate_probability(env, "MAX_CONTRADICTION_PROBABILITY", errors)
    _validate_probability(env, "MIN_ENTAILMENT_PROBABILITY", errors)

    return ValidationReport(
        is_valid=len(errors) == 0,
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".env")
    allow_ph = "--template" in sys.argv
    if not target.exists():
        print(f"ERROR: Environment file not found: {target}")
        sys.exit(1)

    parsed_env = parse_env_file(target)
    report = validate_environment(parsed_env, allow_placeholders=allow_ph)

    for warning in report.warnings:
        print(f"WARNING: {warning}")
    for error in report.errors:
        print(f"ERROR: {error}")

    if report.is_valid:
        print(f"OK: Environment configuration '{target}' passed all validation checks.")
        sys.exit(0)
    sys.exit(1)
