from datetime import UTC, datetime, timedelta
import logging
from typing import Any

from jose import JWTError, jwt
from passlib.exc import PasswordValueError, UnknownHashError
from passlib.context import CryptContext

from app.core.config import settings


logger = logging.getLogger(__name__)
password_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return password_context.verify(plain_password, hashed_password)
    except (PasswordValueError, UnknownHashError, ValueError) as exc:
        logger.warning("Password verification failed because the hash is invalid: %s", exc)
        return False


def get_password_hash(password: str) -> str:
    try:
        return password_context.hash(password)
    except Exception:
        logger.exception("Password hashing failed")
        raise


def create_access_token(subject: str, expires_delta: timedelta | None = None) -> str:
    expire = datetime.now(UTC) + (
        expires_delta or timedelta(minutes=settings.access_token_expire_minutes)
    )
    payload: dict[str, Any] = {"sub": subject, "exp": expire, "type": "access"}
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=[settings.jwt_algorithm])
    except JWTError as exc:
        raise ValueError("Invalid access token") from exc
