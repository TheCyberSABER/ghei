"""SQLAlchemy engine creation, session lifecycle, and startup initialization."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Generator
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import create_engine, event, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.crypto import hash_password
from app.models.entities import Base, DetectionRule, User

logger = logging.getLogger(__name__)

_engine_cache: dict[str, Engine] = {}
_sessionmaker_cache: dict[str, sessionmaker[Session]] = {}


def build_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine configured for SQLite or PostgreSQL."""
    if database_url in _engine_cache:
        return _engine_cache[database_url]

    is_sqlite = database_url.startswith("sqlite")
    kwargs: dict[str, Any] = {"future": True}
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        kwargs["pool_pre_ping"] = True

    engine = create_engine(database_url, **kwargs)

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn: Any, _conn_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    _engine_cache[database_url] = engine
    _sessionmaker_cache[database_url] = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    return engine


def get_session_factory(settings: Settings | None = None) -> sessionmaker[Session]:
    """Return sessionmaker bound to configured database URL."""
    cfg = settings or get_settings()
    if cfg.database_url not in _sessionmaker_cache:
        build_engine(cfg.database_url)
    return _sessionmaker_cache[cfg.database_url]


def _ensure_schema_columns(engine: Engine) -> None:
    """Apply idempotent additive column migrations for existing databases."""
    inspector = inspect(engine)
    if "scans" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("scans")}
    is_sqlite = engine.dialect.name == "sqlite"
    migrations: list[tuple[str, str]] = [
        ("auto_resume_on_rate_limit", "BOOLEAN NOT NULL DEFAULT 0" if is_sqlite else "BOOLEAN NOT NULL DEFAULT FALSE"),
        ("rate_limit_reset_at", "DATETIME" if is_sqlite else "TIMESTAMPTZ"),
        ("next_resume_at", "DATETIME" if is_sqlite else "TIMESTAMPTZ"),
        ("resume_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("max_resume_attempts", "INTEGER NOT NULL DEFAULT 3"),
        ("resume_state", "JSON NOT NULL DEFAULT '{}'" if is_sqlite else "JSONB NOT NULL DEFAULT '{}'::jsonb"),
    ]
    missing = [(name, ddl) for name, ddl in migrations if name not in existing_cols]
    if not missing:
        return

    with engine.begin() as conn:
        for col_name, col_ddl in missing:
            conn.execute(text(f"ALTER TABLE scans ADD COLUMN {col_name} {col_ddl}"))
            logger.info("Applied schema migration: added scans.%s", col_name)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a transactional database session."""
    factory = get_session_factory()
    db = factory()
    try:
        yield db
    finally:
        db.close()


def init_db(settings: Settings | None = None) -> None:
    """Create database schema, seed initial admin user, and sync built-in detection rules."""
    cfg = settings or get_settings()
    if cfg.database_url.startswith("sqlite:///"):
        db_file = Path(cfg.database_url.removeprefix("sqlite:///"))
        if str(db_file) != ":memory:":
            db_file.parent.mkdir(parents=True, exist_ok=True)

    engine = build_engine(cfg.database_url)
    Base.metadata.create_all(bind=engine)
    _ensure_schema_columns(engine)

    factory = get_session_factory(cfg)
    with factory() as db:
        _ensure_admin_user(db, cfg)
        _sync_builtin_rules(db, cfg)
        db.commit()


def _ensure_admin_user(db: Session, cfg: Settings) -> None:
    existing = db.scalar(select(User).where(User.username == cfg.admin_username))
    if existing:
        return

    password_hash = cfg.admin_password_hash.strip()
    if not password_hash:
        if cfg.admin_password:
            password_hash = hash_password(cfg.admin_password)
        elif cfg.app_env == "production":
            raise RuntimeError(
                "No admin user exists and neither GHEI_ADMIN_PASSWORD nor "
                "GHEI_ADMIN_PASSWORD_HASH is configured in production."
            )
        else:
            # Generate an ephemeral non-hardcoded dev bootstrap password once
            generated_pw = secrets.token_urlsafe(14)
            password_hash = hash_password(generated_pw)
            notice_path = cfg.data_dir / ".bootstrap_admin_password"
            notice_path.write_text(
                f"Initial development admin username: {cfg.admin_username}\n"
                f"Generated password: {generated_pw}\n"
                "Set GHEI_ADMIN_PASSWORD in .env and delete this file.\n",
                encoding="utf-8",
            )
            logger.warning(
                "Bootstrapped development admin '%s'. Set GHEI_ADMIN_PASSWORD in .env; "
                "initial credentials written to %s",
                cfg.admin_username,
                notice_path,
            )

    db.add(
        User(
            username=cfg.admin_username,
            password_hash=password_hash,
            role="admin",
            is_active=True,
        )
    )


def _sync_builtin_rules(db: Session, cfg: Settings) -> None:
    rules_path = Path(cfg.rules_path)
    if not rules_path.exists():
        logger.warning("Default rules file not found at %s", rules_path)
        return

    raw = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
    rule_defs = raw.get("rules", [])
    existing_map = {
        r.rule_id: r
        for r in db.scalars(select(DetectionRule)).all()
    }

    for item in rule_defs:
        rid = item["rule_id"]
        if rid in existing_map:
            rule = existing_map[rid]
            if rule.is_builtin:
                rule.name = item["name"]
                rule.category = item["category"]
                rule.pattern = item["pattern"]
                rule.capture_group = int(item.get("capture_group", 1))
                rule.keywords = list(item.get("keywords", []))
                rule.min_entropy = float(item.get("min_entropy", 3.2))
                rule.description = item.get("description", "")
        else:
            db.add(
                DetectionRule(
                    rule_id=rid,
                    name=item["name"],
                    category=item["category"],
                    pattern=item["pattern"],
                    capture_group=int(item.get("capture_group", 1)),
                    severity=item.get("severity", "MEDIUM"),
                    keywords=list(item.get("keywords", [])),
                    min_entropy=float(item.get("min_entropy", 3.2)),
                    enabled=True,
                    is_builtin=True,
                    description=item.get("description", ""),
                )
            )


def check_database_health(db: Session) -> bool:
    """Run a lightweight connectivity check against SQLite or PostgreSQL."""
    try:
        db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def clear_db_caches() -> None:
    """Dispose cached engines (used in test isolation)."""
    for engine in _engine_cache.values():
        engine.dispose()
    _engine_cache.clear()
    _sessionmaker_cache.clear()
