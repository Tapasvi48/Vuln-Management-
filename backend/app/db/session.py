from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings

# The pool has to cover the scoring workers as well as request handlers. Each worker holds
# its own Session for the length of one dedup_key (a model call, so seconds), and on the
# default pool_size=5 raising ai_scoring_workers would just move the queue from the GPU to
# connection checkout - the run would look parallel and execute nearly serially. Sized to the
# workers plus headroom for the API, with overflow for bursts.
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_size=max(10, settings.ai_scoring_workers + 5),
    max_overflow=20,  # background enricher + scoring workers + API requests at once
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
