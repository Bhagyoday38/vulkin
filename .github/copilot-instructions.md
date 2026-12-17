# Project: Local-First CVE Intelligence & Vulnerability Management Platform

## Core Architecture & Stack
- **Backend:** Python 3.11+ (FastAPI), SQLAlchemy (async), Pydantic v2
- **Database & Cache:** PostgreSQL (primary storage), Redis (caching & rate-limit queues)
- **CLI:** Typer + Rich (for formatted terminal tables and progress bars)
- **Web UI:** Next.js / React + Tailwind CSS (communicating strictly via REST API)
- **Design Principle:** Local-first, modular connector pattern, zero-trust/safe execution (never execute privileged system commands automatically).

## Strict Engineering & API Rules
1. **Rate-Limit & Resilience:** External APIs (NVD, CVE.org, FIRST EPSS, CISA KEV, OSV.dev, GitHub Advisory, ENISA EUVD) have strict rate limits. Implement exponential backoff, Redis TTL caching, and configurable request throttling (e.g., 6-second delay for unauthenticated NVD calls, batch sizes <= 100).
2. **Corporate Network Compatibility:** All HTTP clients (`httpx`) must read an environment variable `VERIFY_SSL` (default `True`, settable to `False` for environments with custom SSL inspection proxies) and respect standard `HTTP_PROXY`/`HTTPS_PROXY` env vars.
3. **Source Attribution:** Every piece of vulnerability data stored or returned must retain its `source`, `fetched_at` timestamp, and raw confidence/evidence metadata.
4. **Modularity:** Build every intelligence feed as an independent adapter inheriting from `BaseIntelConnector` so new sources (up to 46+) can be plugged in without modifying core business logic.
