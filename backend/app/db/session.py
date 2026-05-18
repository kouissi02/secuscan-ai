from collections.abc import AsyncGenerator
import logging

from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.db.base import Base


engine = create_async_engine(settings.database_url, pool_pre_ping=True)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)
logger = logging.getLogger(__name__)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def create_database_tables() -> None:
    import app.models  # noqa: F401

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        await connection.run_sync(_ensure_schema_compatibility)


def _ensure_schema_compatibility(sync_connection) -> None:
    inspector = inspect(sync_connection)
    table_names = set(inspector.get_table_names())

    if "users" in table_names:
        user_columns = {column["name"] for column in inspector.get_columns("users")}
        if "role" not in user_columns:
            logger.info("Adding missing users.role column")
            sync_connection.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR(32) DEFAULT 'owner' NOT NULL"))
        if "organization_id" not in user_columns:
            logger.info("Adding missing users.organization_id column")
            sync_connection.execute(text("ALTER TABLE users ADD COLUMN organization_id VARCHAR(36)"))

    if "scans" in table_names:
        scan_columns = {column["name"] for column in inspector.get_columns("scans")}
        if "results" not in scan_columns:
            logger.info("Adding missing scans.results column")
            sync_connection.execute(text("ALTER TABLE scans ADD COLUMN results JSON"))
            if "result" in scan_columns:
                logger.info("Copying existing scans.result values into scans.results")
                sync_connection.execute(
                    text("UPDATE scans SET results = result WHERE results IS NULL")
                )
        if "error" not in scan_columns:
            logger.info("Adding missing scans.error column")
            sync_connection.execute(text("ALTER TABLE scans ADD COLUMN error TEXT"))
        if "score" not in scan_columns:
            logger.info("Adding missing scans.score column")
            sync_connection.execute(text("ALTER TABLE scans ADD COLUMN score INTEGER"))
        if "grade" not in scan_columns:
            logger.info("Adding missing scans.grade column")
            sync_connection.execute(text("ALTER TABLE scans ADD COLUMN grade VARCHAR(4)"))
        if "risk_level" not in scan_columns:
            logger.info("Adding missing scans.risk_level column")
            sync_connection.execute(text("ALTER TABLE scans ADD COLUMN risk_level VARCHAR(32)"))
        if "organization_id" not in scan_columns:
            logger.info("Adding missing scans.organization_id column")
            sync_connection.execute(text("ALTER TABLE scans ADD COLUMN organization_id VARCHAR(36)"))
