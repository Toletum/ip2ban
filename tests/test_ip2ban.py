"""Unit and endpoint tests for the Ip2Ban service."""

import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings, load_settings
from app.database import Base, IpAddress, parse_networks
from app.main import create_app
from app.service import extract_client_ip, is_whitelist_mode, parse_ip


def make_settings(**overrides: object) -> Settings:
    """Create test Settings with safe defaults."""
    base = {
        "abuse_key": "test-abuse-key",
        "mysql_database": "mayordomo",
        "mysql_host": "127.0.0.1",
        "mysql_password": "secret",
        "mysql_port": 3306,
        "mysql_user": "mayordomo",
        "abuse_confidence_threshold": 50,
        "abuse_max_age_days": 90,
        "abuse_cache_ttl": 300,
        "abuse_cache_maxsize": 100,
        "abuse_timeout_seconds": 2.0,
        "abuse_fail_open": True,
        "whitelist_cache_ttl": 300,
    }
    base.update(overrides)
    return Settings(**base)


def make_sqlite_session_factory(rows: list[tuple[str | None, str | None]]):
    """Create an in-memory SQLite database populated with IpAddress rows."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with session_factory() as session:
        for ip_value, description in rows:
            session.add(IpAddress(ip=ip_value, description=description))
        session.commit()
    return engine, session_factory


class TestHelpers(unittest.TestCase):
    """Tests for header extraction, IP parsing, and CIDR validation."""

    def test_extract_client_ip_priority(self) -> None:
        self.assertEqual(
            extract_client_ip(
                {"x-forwarded-for": "8.8.8.8, 10.0.0.1", "x-real-ip": "1.1.1.1"},
                "127.0.0.1",
            ),
            "8.8.8.8",
        )
        self.assertEqual(
            extract_client_ip({"x-real-ip": "1.1.1.1"}, "127.0.0.1"),
            "1.1.1.1",
        )
        self.assertEqual(extract_client_ip({}, "127.0.0.1"), "127.0.0.1")
        self.assertIsNone(extract_client_ip({}, None))

    def test_is_whitelist_mode(self) -> None:
        self.assertTrue(is_whitelist_mode({"whitelist": "YES"}))
        self.assertTrue(is_whitelist_mode({"whitelist": " yes "}))
        self.assertFalse(is_whitelist_mode({"whitelist": "NO"}))
        self.assertFalse(is_whitelist_mode({}))

    def test_parse_ip(self) -> None:
        self.assertIsNotNone(parse_ip("8.8.8.8"))
        self.assertIsNotNone(parse_ip("2001:4860:4860::8888"))
        self.assertIsNone(parse_ip("not-an-ip"))
        self.assertIsNone(parse_ip(None))

    def test_parse_networks_ignores_null_and_invalid_with_warning(self) -> None:
        with self.assertLogs("ip2ban.database", level="WARNING") as captured:
            networks = parse_networks(
                [
                    (1, "192.168.1.0/24"),
                    (2, "10.0.0.1"),
                    (3, None),
                    (4, "   "),
                    (5, "999.999.999.999"),
                    (6, "2001:db8::/32"),
                ]
            )
        self.assertEqual(len(networks), 3)
        self.assertEqual(len(captured.output), 3)

    def test_load_settings_strips_outer_quotes(self) -> None:
        env = {
            "ABUSE_KEY": '"my-api-key"',
            "MYSQL_DATABASE": "'mayordomo'",
            "MYSQL_HOST": "'db'",
            "MYSQL_PASSWORD": '"p\'a\"ss"',
            "MYSQL_PORT": '"3306"',
            "MYSQL_USER": '"mayordomo"',
            "ABUSE_CONFIDENCE_THRESHOLD": '"75"',
            "ABUSE_MAX_AGE_DAYS": "'30'",
            "ABUSE_CACHE_TTL": '"120"',
            "ABUSE_CACHE_MAXSIZE": '"500"',
            "ABUSE_TIMEOUT_SECONDS": '"2.5"',
            "ABUSE_FAIL_OPEN": '"false"',
            "WHITELIST_CACHE_TTL": "'45'",
        }
        with patch.dict(os.environ, env, clear=True):
            settings = load_settings(env_file=None)
        self.assertEqual(settings.abuse_key, "my-api-key")
        self.assertEqual(settings.mysql_database, "mayordomo")
        self.assertEqual(settings.mysql_host, "db")
        self.assertEqual(settings.mysql_password, "p'a\"ss")
        self.assertEqual(settings.mysql_port, 3306)
        self.assertEqual(settings.mysql_user, "mayordomo")
        self.assertEqual(settings.abuse_confidence_threshold, 75)
        self.assertEqual(settings.abuse_max_age_days, 30)
        self.assertEqual(settings.abuse_cache_ttl, 120)
        self.assertEqual(settings.abuse_cache_maxsize, 500)
        self.assertEqual(settings.abuse_timeout_seconds, 2.5)
        self.assertFalse(settings.abuse_fail_open)
        self.assertEqual(settings.whitelist_cache_ttl, 45)


class TestIp2BanEndpoints(unittest.TestCase):
    """Integration tests for /health and /ip2ban across WhiteList and AbuseIPDB modes."""

    def test_health(self) -> None:
        engine, session_factory = make_sqlite_session_factory([])
        try:
            async def handler(_: httpx.Request) -> httpx.Response:
                return httpx.Response(200, json={"data": {"abuseConfidenceScore": 0}})

            client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
            app = create_app(make_settings(), session_factory=session_factory, http_client=client)
            with TestClient(app) as tc:
                resp = tc.get("/health")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.json(), {"status": "ok"})
        finally:
            engine.dispose()

    def test_whitelist_mode_cidr_single_invalid_and_cache(self) -> None:
        engine, session_factory = make_sqlite_session_factory(
            [
                ("192.168.10.0/24", "LAN"),
                ("10.0.0.5", "Single host"),
                ("2001:db8::/32", "IPv6 range"),
                (None, "Null row"),
                ("invalid-cidr", "Broken row"),
            ]
        )
        try:
            app = create_app(
                make_settings(),
                session_factory=session_factory,
                http_client=httpx.AsyncClient(),
            )
            with TestClient(app) as tc:
                with self.assertLogs("ip2ban", level="INFO") as logs:
                    r_cidr = tc.get(
                        "/ip2ban",
                        headers={"WhiteList": "YES", "X-Forwarded-For": "192.168.10.42, 10.0.0.1"},
                    )
                    r_single = tc.get(
                        "/ip2ban",
                        headers={"WhiteList": "YES", "X-Real-Ip": "10.0.0.5"},
                    )
                    r_ipv6 = tc.get(
                        "/ip2ban",
                        headers={"WhiteList": "YES", "X-Forwarded-For": "2001:db8::1"},
                    )
                    r_denied = tc.get(
                        "/ip2ban",
                        headers={"WhiteList": "YES", "X-Forwarded-For": "8.8.8.8"},
                    )

                self.assertEqual(r_cidr.status_code, 200)
                self.assertEqual(r_single.status_code, 200)
                self.assertEqual(r_ipv6.status_code, 200)
                self.assertEqual(r_denied.status_code, 401)
                self.assertTrue(any("mode=WhiteList cache=MISS status=200" in line for line in logs.output))
                self.assertTrue(any("mode=WhiteList cache=HIT status=200" in line for line in logs.output))
                self.assertTrue(any("mode=WhiteList cache=HIT status=401" in line for line in logs.output))
        finally:
            engine.dispose()

    def test_abuse_ipdb_clean_abusive_and_cached(self) -> None:
        calls: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            ip = request.url.params["ipAddress"]
            calls.append(ip)
            self.assertEqual(request.headers["Key"], "test-abuse-key")
            score = 85 if ip == "1.1.1.1" else 5
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": score}})

        engine, session_factory = make_sqlite_session_factory([])
        try:
            http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
            app = create_app(make_settings(), session_factory=session_factory, http_client=http_client)
            with TestClient(app) as tc:
                with self.assertLogs("ip2ban", level="INFO") as logs:
                    r_clean_1 = tc.get("/ip2ban", headers={"X-Forwarded-For": "8.8.8.8"})
                    r_clean_2 = tc.get("/ip2ban", headers={"X-Forwarded-For": "8.8.8.8"})
                    r_bad_1 = tc.get("/ip2ban", headers={"X-Forwarded-For": "1.1.1.1"})
                    r_bad_2 = tc.get("/ip2ban", headers={"X-Forwarded-For": "1.1.1.1"})

                self.assertEqual(r_clean_1.status_code, 200)
                self.assertEqual(r_clean_2.status_code, 200)
                self.assertEqual(r_bad_1.status_code, 401)
                self.assertEqual(r_bad_2.status_code, 401)
                self.assertEqual(calls, ["8.8.8.8", "1.1.1.1"])
                self.assertTrue(any("mode=AbuseIPDB cache=MISS status=200" in line for line in logs.output))
                self.assertTrue(any("mode=AbuseIPDB cache=HIT status=200" in line for line in logs.output))
                self.assertTrue(any("mode=AbuseIPDB cache=MISS status=401" in line for line in logs.output))
                self.assertTrue(any("mode=AbuseIPDB cache=HIT status=401" in line for line in logs.output))
        finally:
            engine.dispose()

    def test_abuse_ipdb_skips_private_ip(self) -> None:
        calls: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request.url.params["ipAddress"])
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 100}})

        engine, session_factory = make_sqlite_session_factory([])
        try:
            http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
            app = create_app(make_settings(), session_factory=session_factory, http_client=http_client)
            with TestClient(app) as tc:
                resp = tc.get("/ip2ban", headers={"X-Forwarded-For": "127.0.0.1"})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(calls, [])
        finally:
            engine.dispose()

    def test_abuse_ipdb_error_resilience(self) -> None:
        async def failing_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout", request=request)

        engine, session_factory = make_sqlite_session_factory([])
        try:
            open_client = httpx.AsyncClient(transport=httpx.MockTransport(failing_handler))
            app_open = create_app(
                make_settings(abuse_fail_open=True),
                session_factory=session_factory,
                http_client=open_client,
            )
            with TestClient(app_open) as tc:
                self.assertEqual(tc.get("/ip2ban", headers={"X-Forwarded-For": "8.8.8.8"}).status_code, 200)

            closed_client = httpx.AsyncClient(transport=httpx.MockTransport(failing_handler))
            app_closed = create_app(
                make_settings(abuse_fail_open=False),
                session_factory=session_factory,
                http_client=closed_client,
            )
            with TestClient(app_closed) as tc:
                self.assertEqual(tc.get("/ip2ban", headers={"X-Forwarded-For": "8.8.8.8"}).status_code, 401)
        finally:
            engine.dispose()

    def test_abuse_ipdb_missing_key_respects_fail_open(self) -> None:
        engine, session_factory = make_sqlite_session_factory([])
        try:
            app_open = create_app(
                make_settings(abuse_key="", abuse_fail_open=True),
                session_factory=session_factory,
                http_client=httpx.AsyncClient(),
            )
            with TestClient(app_open) as tc:
                self.assertEqual(tc.get("/ip2ban", headers={"X-Forwarded-For": "8.8.8.8"}).status_code, 200)

            app_closed = create_app(
                make_settings(abuse_key="", abuse_fail_open=False),
                session_factory=session_factory,
                http_client=httpx.AsyncClient(),
            )
            with TestClient(app_closed) as tc:
                self.assertEqual(tc.get("/ip2ban", headers={"X-Forwarded-For": "8.8.8.8"}).status_code, 401)
        finally:
            engine.dispose()

    def test_websocket_upgrade_and_invalid_ip_headers(self) -> None:
        engine, session_factory = make_sqlite_session_factory([("10.0.0.1", "WS client")])
        try:
            app = create_app(
                make_settings(),
                session_factory=session_factory,
                http_client=httpx.AsyncClient(),
            )
            with TestClient(app) as tc:
                ws_upgrade = tc.get(
                    "/ip2ban",
                    headers={
                        "WhiteList": "YES",
                        "X-Forwarded-For": "10.0.0.1",
                        "Connection": "Upgrade",
                        "Upgrade": "websocket",
                        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                        "Sec-WebSocket-Version": "13",
                    },
                )
                self.assertEqual(ws_upgrade.status_code, 200)
                self.assertEqual(ws_upgrade.content, b"")

                post_resp = tc.post(
                    "/ip2ban",
                    headers={"WhiteList": "YES", "X-Forwarded-For": "10.0.0.1"},
                    content=b"should-not-be-allowed",
                )
                self.assertEqual(post_resp.status_code, 405)

                invalid_ip = tc.get(
                    "/ip2ban",
                    headers={"WhiteList": "YES", "X-Forwarded-For": "not-an-ip"},
                )
                self.assertEqual(invalid_ip.status_code, 401)
        finally:
            engine.dispose()

    def test_whitelist_database_error_fails_closed(self) -> None:
        def broken_session_factory():
            raise RuntimeError("MySQL unavailable")

        app = create_app(
            make_settings(),
            session_factory=broken_session_factory,
            http_client=httpx.AsyncClient(),
        )
        with TestClient(app) as tc:
            resp = tc.get("/ip2ban", headers={"WhiteList": "YES", "X-Forwarded-For": "10.0.0.1"})
            self.assertEqual(resp.status_code, 401)


if __name__ == "__main__":
    unittest.main()
