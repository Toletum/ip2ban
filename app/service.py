"""Core IP extraction, WhiteList CIDR matching, and AbuseIPDB lookup logic."""

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
import logging
import threading

from cachetools import TTLCache
import httpx
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.database import IPNetwork, fetch_whitelist_networks

logger = logging.getLogger("ip2ban.service")

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
WHITELIST_CACHE_KEY = "networks"

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class CheckResult:
    """Decision returned by either WhiteList or AbuseIPDB evaluation."""

    allowed: bool
    mode: str
    cache_status: str
    reason: str


def is_whitelist_mode(headers: Mapping[str, str]) -> bool:
    """Return True when the request explicitly enables WhiteList mode."""
    return headers.get("whitelist", "").strip().upper() == "YES"


def extract_client_ip(headers: Mapping[str, str], client_host: str | None) -> str | None:
    """Extract client IP prioritizing X-Forwarded-For, then X-Real-Ip, then socket host."""
    forwarded_for = headers.get("x-forwarded-for", "")
    if forwarded_for:
        first_ip = forwarded_for.split(",", 1)[0].strip()
        if first_ip:
            return first_ip

    real_ip = headers.get("x-real-ip", "").strip()
    if real_ip:
        return real_ip

    if client_host and client_host.strip():
        return client_host.strip()

    return None


def parse_ip(raw_ip: str | None) -> IPAddress | None:
    """Parse an IPv4/IPv6 string or return None if missing or invalid."""
    if not raw_ip:
        return None
    try:
        return ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return None


def is_ip_in_networks(ip_obj: IPAddress, networks: tuple[IPNetwork, ...]) -> bool:
    """Check whether an IP address belongs to any parsed IPv4/IPv6 network."""
    return any(ip_obj.version == network.version and ip_obj in network for network in networks)


class Ip2BanService:
    """Evaluates client IPs using cached WhiteList CIDR rules or AbuseIPDB."""

    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        http_client: httpx.AsyncClient,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.http_client = http_client
        self._abuse_cache: TTLCache[str, tuple[bool, int]] = TTLCache(
            maxsize=settings.abuse_cache_maxsize,
            ttl=settings.abuse_cache_ttl,
        )
        self._whitelist_cache: TTLCache[str, tuple[IPNetwork, ...]] = TTLCache(
            maxsize=1,
            ttl=settings.whitelist_cache_ttl,
        )
        self._cache_lock = threading.Lock()
        self._whitelist_refresh_lock = asyncio.Lock()

    async def check_whitelist(self, ip_obj: IPAddress) -> CheckResult:
        """Allow the IP only if it matches an entry in the MySQL ipaddress table."""
        with self._cache_lock:
            cached_networks = self._whitelist_cache.get(WHITELIST_CACHE_KEY)

        if cached_networks is not None:
            matched = is_ip_in_networks(ip_obj, cached_networks)
            return CheckResult(
                allowed=matched,
                mode="WhiteList",
                cache_status="HIT",
                reason="matched" if matched else "not whitelisted",
            )

        async with self._whitelist_refresh_lock:
            with self._cache_lock:
                cached_networks = self._whitelist_cache.get(WHITELIST_CACHE_KEY)

            if cached_networks is not None:
                matched = is_ip_in_networks(ip_obj, cached_networks)
                return CheckResult(
                    allowed=matched,
                    mode="WhiteList",
                    cache_status="HIT",
                    reason="matched" if matched else "not whitelisted",
                )

            try:
                networks = await asyncio.to_thread(fetch_whitelist_networks, self.session_factory)
            except Exception:
                logger.exception("Failed to load whitelist entries from MySQL")
                return CheckResult(
                    allowed=False,
                    mode="WhiteList",
                    cache_status="MISS",
                    reason="database error",
                )

            with self._cache_lock:
                self._whitelist_cache[WHITELIST_CACHE_KEY] = networks

        matched = is_ip_in_networks(ip_obj, networks)
        return CheckResult(
            allowed=matched,
            mode="WhiteList",
            cache_status="MISS",
            reason="matched" if matched else "not whitelisted",
        )

    async def check_abuse_ipdb(self, ip_obj: IPAddress) -> CheckResult:
        """Query AbuseIPDB and block the IP if its abuse score meets the threshold."""
        if not ip_obj.is_global:
            return CheckResult(
                allowed=True,
                mode="AbuseIPDB",
                cache_status="SKIP",
                reason="non-global ip",
            )

        ip_str = str(ip_obj)
        with self._cache_lock:
            cached_entry = self._abuse_cache.get(ip_str)

        if cached_entry is not None:
            allowed, score = cached_entry
            return CheckResult(
                allowed=allowed,
                mode="AbuseIPDB",
                cache_status="HIT",
                reason=f"score={score}",
            )

        if not self.settings.abuse_key:
            logger.warning("ABUSE_KEY is not configured; skipping AbuseIPDB lookup for %s", ip_str)
            return CheckResult(
                allowed=self.settings.abuse_fail_open,
                mode="AbuseIPDB",
                cache_status="SKIP",
                reason="missing ABUSE_KEY",
            )

        try:
            response = await self.http_client.get(
                ABUSEIPDB_CHECK_URL,
                headers={
                    "Key": self.settings.abuse_key,
                    "Accept": "application/json",
                },
                params={
                    "ipAddress": ip_str,
                    "maxAgeInDays": self.settings.abuse_max_age_days,
                },
            )
            response.raise_for_status()
            payload = response.json()
            score = int(payload["data"]["abuseConfidenceScore"])
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            logger.error("AbuseIPDB lookup failed for %s: %s", ip_str, exc)
            return CheckResult(
                allowed=self.settings.abuse_fail_open,
                mode="AbuseIPDB",
                cache_status="MISS",
                reason=f"api error ({exc.__class__.__name__})",
            )

        allowed = score < self.settings.abuse_confidence_threshold
        with self._cache_lock:
            self._abuse_cache[ip_str] = (allowed, score)

        return CheckResult(
            allowed=allowed,
            mode="AbuseIPDB",
            cache_status="MISS",
            reason=f"score={score}",
        )
