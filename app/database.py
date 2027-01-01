"""SQLAlchemy setup, IpAddress model, and whitelist CIDR loader."""

from collections.abc import Iterable
import ipaddress
import logging

from sqlalchemy import Column, Engine, Integer, String, create_engine
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session, declarative_base, sessionmaker

logger = logging.getLogger("ip2ban.database")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

Base = declarative_base()


class IpAddress(Base):
    """
    SQLAlchemy Model for the 'ipaddress' table.
    Reflects the schema: ID, ip (CIDR), description.
    """

    __tablename__ = "ipaddress"

    # Primary Key
    ID = Column(Integer, primary_key=True)
    # Stores the IP/CIDR string (e.g., '192.168.1.0/24' or '10.0.0.1')
    ip = Column(String(255), nullable=True)
    description = Column(String(255), nullable=True)


def create_db_engine(database_url: str | URL) -> Engine:
    """Create a SQLAlchemy engine tuned for long-running proxy auth lookups."""
    url_str = str(database_url)
    connect_args = {"connect_timeout": 5} if url_str.startswith("mysql") else {}
    return create_engine(
        database_url,
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args=connect_args,
    )


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a SQLAlchemy session factory bound to the given engine."""
    return sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)


def parse_networks(rows: Iterable[tuple[int | None, str | None]]) -> tuple[IPNetwork, ...]:
    """Parse raw (ID, ip) database rows into valid IPv4/IPv6 network objects."""
    networks: list[IPNetwork] = []
    for row_id, raw_ip in rows:
        if raw_ip is None or not raw_ip.strip():
            logger.warning("Ignoring whitelist row ID=%s with empty/NULL ip", row_id)
            continue
        candidate = raw_ip.strip()
        try:
            networks.append(ipaddress.ip_network(candidate, strict=False))
        except ValueError:
            logger.warning("Ignoring whitelist row ID=%s with invalid IP/CIDR %r", row_id, candidate)
    return tuple(networks)


def fetch_whitelist_networks(session_factory: sessionmaker[Session]) -> tuple[IPNetwork, ...]:
    """Query the 'ipaddress' table and return parsed IP/CIDR whitelist networks."""
    with session_factory() as session:
        rows = session.query(IpAddress.ID, IpAddress.ip).all()
    return parse_networks(rows)
