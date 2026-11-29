from __future__ import annotations

from collections.abc import AsyncIterator
from functools import lru_cache

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from .config import get_database_config


@lru_cache(maxsize=1)
def get_async_engine() -> AsyncEngine:
    config = get_database_config()
    if config.backend != "postgresql":
        raise RuntimeError(
            "Settings persistence requires the PostgreSQL database backend."
        )

    url = config.url.set(drivername="postgresql+asyncpg")
    return create_async_engine(
        url,
        pool_size=config.pool_size,
        max_overflow=config.max_overflow,
        pool_timeout=config.pool_timeout,
        pool_recycle=config.pool_recycle,
        pool_pre_ping=config.pool_pre_ping,
        echo=config.echo,
        echo_pool=config.echo_pool,
        hide_parameters=True,
        connect_args={"timeout": config.connect_timeout},
    )


@lru_cache(maxsize=1)
def get_async_session_factory() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=get_async_engine(),
        autoflush=False,
        expire_on_commit=False,
    )


async def get_session() -> AsyncIterator[AsyncSession]:
    async with get_async_session_factory()() as session:
        try:
            yield session
        except BaseException:
            await session.rollback()
            raise


async def dispose_async_database() -> None:
    if get_async_engine.cache_info().currsize:
        await get_async_engine().dispose()

    get_async_session_factory.cache_clear()
    get_async_engine.cache_clear()


__all__ = [
    "dispose_async_database",
    "get_async_engine",
    "get_async_session_factory",
    "get_session",
]
