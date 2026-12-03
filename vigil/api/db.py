from __future__ import annotations

from collections.abc import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings


class Base(DeclarativeBase):
    pass


_engine = None
_SessionFactory = None


def configure_database(url: str | None = None):
    global _engine, _SessionFactory
    database_url = url if url is not None else settings.database_url
    if not database_url:
        raise RuntimeError("VIGIL_DATABASE_URL is required")
    _engine = create_engine(database_url, pool_pre_ping=True, future=True)
    _SessionFactory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine


def get_engine():
    if _engine is None:
        configure_database()
    return _engine


def get_db() -> Generator[Session, None, None]:
    if _SessionFactory is None:
        configure_database()
    db = _SessionFactory()
    try:
        yield db
    finally:
        db.close()
