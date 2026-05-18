import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_password_hash, verify_password
from app.models.organization import Organization
from app.models.user import User
from app.schemas.user import UserCreate


logger = logging.getLogger(__name__)


async def get_user_by_email(db: AsyncSession, email: str) -> User | None:
    result = await db.execute(select(User).where(User.email == email.lower()))
    return result.scalar_one_or_none()


async def get_user_by_id(db: AsyncSession, user_id: str) -> User | None:
    result = await db.execute(select(User).where(User.id == user_id))
    return result.scalar_one_or_none()


async def create_user(db: AsyncSession, user_in: UserCreate) -> User:
    normalized_email = user_in.email.lower()
    organization_name = normalized_email.split("@", 1)[-1]
    organization = Organization(
        name=organization_name,
        slug=f"{organization_name.replace('.', '-')}-{normalized_email.split('@', 1)[0]}",
    )
    user = User(
        email=normalized_email,
        full_name=user_in.full_name,
        hashed_password=get_password_hash(user_in.password),
        organization=organization,
    )
    db.add(organization)
    db.add(user)
    try:
        await db.commit()
        await db.refresh(user)
    except IntegrityError:
        await db.rollback()
        logger.info("User registration conflicted for email=%s", normalized_email)
        raise
    except Exception:
        await db.rollback()
        logger.exception("User registration failed for email=%s", normalized_email)
        raise
    return user


async def authenticate_user(
    db: AsyncSession,
    email: str,
    password: str,
) -> User | None:
    user = await get_user_by_email(db, email)
    if not user:
        logger.info("Login failed for unknown email=%s", email.lower())
        return None
    if not verify_password(password, user.hashed_password):
        logger.info("Login failed because password did not verify for email=%s", email.lower())
        return None
    return user
