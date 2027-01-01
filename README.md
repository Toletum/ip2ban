# Ip2Ban

FastAPI HTTP service acting as a `forward_auth` backend for **Caddy**, with full WebSocket upgrade compatibility.

- **Default mode (`AbuseIPDB`)**: checks the client IP against AbuseIPDB (`https://api.abuseipdb.com/api/v2/check`) and returns `401 Unauthorized` when the confidence score meets or exceeds the configured threshold.
- **WhiteList mode (`WhiteList: YES`)**: checks the client IP against IP addresses and CIDR ranges stored in MySQL (`ipaddress` table) and returns `200 OK` if matched or `401 Unauthorized` otherwise.

## Architecture

```text
Caddy (forward_auth)
    │  GET /ip2ban (never reads request body)
    ▼
FastAPI + Uvicorn (:8084)
    ├── Client IP extractor (X-Forwarded-For → X-Real-Ip → client.host)
    ├── WhiteList: YES?
    │     ├── Yes → TTLCache (parsed IP/CIDR networks) → MySQL (SQLAlchemy + PyMySQL, via thread pool)
    │     └── No  → TTLCache (IP reputation score)    → AbuseIPDB API (async httpx client)
    └── Structured decision log (ip, mode, cache HIT/MISS, status 200/401)
```

### Project Layout

```text
ip2ban/
├── app/
│   ├── __init__.py
│   ├── config.py        # Loads .env_toletum and environment variables
│   ├── database.py      # SQLAlchemy engine, session, IpAddress model, CIDR loader
│   ├── service.py       # IP extraction, TTLCache-backed WhiteList & AbuseIPDB checks
│   └── main.py          # FastAPI app, lifespan, /ip2ban and /health endpoints
├── tests/
│   └── test_ip2ban.py   # Unit & endpoint tests
├── .dockerignore
├── .env_toletum.example # Configuration template (real .env_toletum is gitignored)
├── .gitignore
├── Dockerfile           # python:3.12-slim exposing port 8084
├── requirements.txt
└── README.md
```

### Key Design Choices

- **WebSocket safe & non-blocking**: `/ip2ban` is `async def`, accepts `GET` requests only (matching Caddy `forward_auth` and WebSocket upgrade requests), never consumes the request body, and returns an empty `200` or `401` response. The MySQL `ipaddress` table is managed externally (Ip2Ban only performs read-only queries via `asyncio.to_thread`).
- **Caching (`cachetools.TTLCache`)**:
  - Parsed WhiteList networks from MySQL are cached in memory (single cache entry) to avoid hitting the database on every request.
  - AbuseIPDB lookup results are cached per IP to protect daily API quota and minimize latency.
- **Resilience**: AbuseIPDB errors, timeouts, or a missing `ABUSE_KEY` are logged clearly without crashing the service (fail-open or fail-closed controlled by `ABUSE_FAIL_OPEN`). Invalid or `NULL` rows in the `ipaddress` table are skipped with a warning log.
- **MySQL errors**: WhiteList lookup failures are logged and return `401 Unauthorized` (fail-closed for access control).
- **Non-global IPs**: Private/loopback/reserved IPs are skipped in `AbuseIPDB` mode (allowed with log) to avoid wasting API quota and triggering API 422 errors, while always being evaluated normally in `WhiteList` mode.

## Configuration

Copy `.env_toletum.example` to `.env_toletum` and set your real values (never commit `.env_toletum`):

```env
ABUSE_KEY="your-abuseipdb-api-key"

MYSQL_DATABASE="mayordomo"
MYSQL_HOST="db"
MYSQL_PASSWORD="your-password"
MYSQL_PORT="3306"
MYSQL_USER="mayordomo"

# Optional tuning
ABUSE_CONFIDENCE_THRESHOLD="50"
ABUSE_MAX_AGE_DAYS="90"
ABUSE_CACHE_TTL="3600"
ABUSE_CACHE_MAXSIZE="10000"
ABUSE_TIMEOUT_SECONDS="3.0"
ABUSE_FAIL_OPEN="true"
WHITELIST_CACHE_TTL="60"
```

## Caddy Integration

### AbuseIPDB Mode
```caddyfile
forward_auth http://127.0.0.1:8084 {
    uri /ip2ban
    header_up Host {host}
    header_up -Connection
    header_up -Upgrade
    @error status 401
    handle_response @error {
        abort
    }
}
```

### WhiteList Mode
```caddyfile
forward_auth http://127.0.0.1:8084 {
    uri /ip2ban
    header_up Host {host}
    header_up -Connection
    header_up -Upgrade
    header_up WhiteList YES
    @error status 401
    handle_response @error {
        abort
    }
}
```

## Local Development

```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
./.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8084
```

### Tests

```bash
./.venv/bin/python -m unittest discover -s tests -v
```

## Podman Usage

### Run a local MySQL instance for testing
```bash
podman run -d --name ip2ban-mysql \
  -e MYSQL_ROOT_PASSWORD=rootpass \
  -e MYSQL_DATABASE=mayordomo \
  -e MYSQL_USER=mayordomo \
  -e MYSQL_PASSWORD=testpass \
  -p 3306:3306 \
  docker.io/library/mysql:8.0
```

### Build and run Ip2Ban
```bash
podman build -t ip2ban:latest .
podman run -d --name ip2ban \
  --env-file .env_toletum \
  -p 8084:8084 \
  ip2ban:latest
```

## Task Checklist

- [x] Document architecture and task checklist in `README.md`
- [x] Add `.gitignore`, `.dockerignore`, `.env_toletum.example`, and `requirements.txt`
- [x] Implement `app/config.py` (load `.env_toletum` and typed settings)
- [x] Implement `app/database.py` (SQLAlchemy setup, `IpAddress` model, CIDR loader)
- [x] Implement `app/service.py` (IP extraction, cached WhiteList & AbuseIPDB checks)
- [x] Implement `app/main.py` (FastAPI app, lifespan, `/ip2ban`, `/health`, logging)
- [x] Add `Dockerfile` (`python:3.12-slim`, port `8084`)
- [x] Write unit and endpoint tests in `tests/test_ip2ban.py`
- [x] Create `.venv`, install dependencies, and run tests (`12/12` passed)
- [x] Update `README.md` checklist with verification results (Podman build and live MySQL + AbuseIPDB checks verified on `ip2ban-net`)
