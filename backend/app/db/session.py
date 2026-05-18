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

    if "scans" in table_names:
        scan_columns = {column["name"] for column in inspector.get_columns("scans")}
        if "result" not in scan_columns:
            logger.info("Adding missing scans.result column")
            sync_connection.execute(text("ALTER TABLE scans ADD COLUMN result JSON"))
        if "error" not in scan_columns:
            logger.info("Adding missing scans.error column")
            sync_connection.execute(text("ALTER TABLE scans ADD COLUMN error TEXT"))
