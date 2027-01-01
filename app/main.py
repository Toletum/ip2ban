"""FastAPI entrypoint exposing /ip2ban for Caddy forward_auth."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request, Response
import httpx
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings, load_settings
from app.database import create_db_engine, create_session_factory
from app.service import Ip2BanService, extract_client_ip, is_whitelist_mode, parse_ip

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("ip2ban")

IGNORED_UVICORN_WARNINGS = (
    "Unsupported upgrade request.",
    "No supported WebSocket library detected.",
)


class _IgnoreUpgradeWarningFilter(logging.Filter):
    """Suppress harmless Uvicorn warnings when Caddy forwards WebSocket upgrade headers."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        return not any(text in message for text in IGNORED_UVICORN_WARNINGS)


def _configure_uvicorn_logging() -> None:
    uvicorn_error_logger = logging.getLogger("uvicorn.error")
    if not any(isinstance(f, _IgnoreUpgradeWarningFilter) for f in uvicorn_error_logger.filters):
        uvicorn_error_logger.addFilter(_IgnoreUpgradeWarningFilter())


def create_app(
    settings: Settings | None = None,
    session_factory: sessionmaker[Session] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create and configure the Ip2Ban FastAPI application."""
    _configure_uvicorn_logging()
    app_settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        owned_engine = None
        owned_client = None

        active_session_factory = session_factory
        if active_session_factory is None:
            owned_engine = create_db_engine(app_settings.database_url)
            active_session_factory = create_session_factory(owned_engine)

        active_http_client = http_client
        if active_http_client is None:
            owned_client = httpx.AsyncClient(timeout=app_settings.abuse_timeout_seconds)
            active_http_client = owned_client

        app.state.service = Ip2BanService(
            settings=app_settings,
            session_factory=active_session_factory,
            http_client=active_http_client,
        )
        logger.info(
            "Ip2Ban started (threshold=%d, abuse_ttl=%ds, whitelist_ttl=%ds, fail_open=%s)",
            app_settings.abuse_confidence_threshold,
            app_settings.abuse_cache_ttl,
            app_settings.whitelist_cache_ttl,
            app_settings.abuse_fail_open,
        )
        try:
            yield
        finally:
            if owned_client is not None:
                await owned_client.aclose()
            if owned_engine is not None:
                owned_engine.dispose()
            logger.info("Ip2Ban stopped")

    app = FastAPI(title="Ip2Ban", version="1.0.0", lifespan=lifespan)

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Lightweight liveness check."""
        return {"status": "ok"}

    @app.get("/ip2ban")
    async def ip2ban(request: Request) -> Response:
        """Evaluate incoming Caddy forward_auth request without reading its body."""
        whitelist = is_whitelist_mode(request.headers)
        mode = "WhiteList" if whitelist else "AbuseIPDB"
        client_host = request.client.host if request.client else None
        raw_ip = extract_client_ip(request.headers, client_host)
        ip_obj = parse_ip(raw_ip)

        if ip_obj is None:
            logger.warning(
                "ip=%s mode=%s cache=SKIP status=401 reason=invalid or missing client ip",
                raw_ip,
                mode,
            )
            return Response(status_code=401)

        service: Ip2BanService = request.app.state.service
        result = await (
            service.check_whitelist(ip_obj) if whitelist else service.check_abuse_ipdb(ip_obj)
        )
        status_code = 200 if result.allowed else 401
        logger.info(
            "ip=%s mode=%s cache=%s status=%d reason=%s",
            ip_obj,
            result.mode,
            result.cache_status,
            status_code,
            result.reason,
        )
        return Response(status_code=status_code)

    return app


app = create_app()
