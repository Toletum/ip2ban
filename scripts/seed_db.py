"""Create the 'ipaddress' table and insert sample WhiteList rows idempotently."""

import os
import sys
import time

from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.config import load_settings
from app.database import Base, IpAddress, create_db_engine, create_session_factory

SAMPLE_ENTRIES = [
    ("127.0.0.1", "Localhost IPv4"),
    ("::1", "Localhost IPv6"),
    ("192.168.1.0/24", "Home LAN subnet"),
    ("10.0.0.0/8", "Private internal network"),
    ("172.16.10.5", "Admin workstation"),
    ("2001:db8::/32", "Documentation IPv6 range"),
]


def wait_for_db(engine, timeout_seconds: int = 90) -> None:
    """Wait until MySQL accepts connections."""
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except OperationalError as exc:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Timed out waiting for MySQL after {timeout_seconds}s") from exc
            print(f"Waiting for MySQL... ({exc.__class__.__name__})", flush=True)
            time.sleep(2)


def seed() -> None:
    settings = load_settings()
    # Allow running against the local Podman port mapping when MYSQL_HOST is not overridden.
    host_override = os.getenv("SEED_MYSQL_HOST")
    url = settings.database_url.set(host=host_override) if host_override else settings.database_url
    print(f"Connecting to MySQL database '{url.database}' at {url.host}:{url.port} as '{url.username}'")

    engine = create_db_engine(url)
    try:
        wait_for_db(engine)
        Base.metadata.create_all(engine)
        session_factory = create_session_factory(engine)
        with session_factory() as session:
            existing = {
                row.ip for row in session.query(IpAddress.ip).all() if row.ip is not None
            }
            inserted = 0
            for ip_value, description in SAMPLE_ENTRIES:
                if ip_value in existing:
                    continue
                session.add(IpAddress(ip=ip_value, description=description))
                inserted += 1
            session.commit()
            rows = session.query(IpAddress).order_by(IpAddress.ID).all()
        print(f"Table 'ipaddress' ready ({inserted} inserted, {len(rows)} total rows):")
        for row in rows:
            print(f"  ID={row.ID} ip={row.ip!r} description={row.description!r}")
    finally:
        engine.dispose()


if __name__ == "__main__":
    sys.exit(seed())
