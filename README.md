# CVE Intelligence

Local-first vulnerability intelligence and management API. The service keeps provider responses with source and fetch-time attribution, uses PostgreSQL for durable records, Redis for TTL caching, and requires explicit CLI invocation for local host inventory collection.

## Run locally

1. Copy `.env.example` to `.env`; configure any provider keys and notification destinations you intend to use.
2. Start the complete container stack: `docker compose up --build -d`.
   - Dashboard: `http://localhost:3000`
   - API docs: `http://localhost:8000/docs`
   - The first startup builds the API and web images and applies migrations before starting the API.
3. To follow startup or migration errors: `docker compose logs -f migrate api web`.
4. To stop the stack without deleting local database/cache data: `docker compose down`.
5. To start only PostgreSQL and Redis for running services directly on the host: `docker compose up -d postgres redis`.
6. To run services directly on the host, install the backend with `python -m pip install -e .`, apply migrations with `alembic upgrade head`, then start the API with `uvicorn app.main:app --reload`.
7. In a second terminal, set up and start the dashboard:
   - Copy `web/.env.example` to `web/.env.local` (change `API_SERVER_URL` if the API is not at `http://127.0.0.1:8000`).
   - Run `cd web`, `npm.cmd install`, then `npm.cmd run dev` in PowerShell (`npm install` / `npm run dev` in shells where the `npm` script is enabled).
   - Open `http://localhost:3000`. The FastAPI API docs are at `http://127.0.0.1:8000/docs`.

The scheduler is opt-in in Docker. Set `ENABLE_SCHEDULER=true` to enable daily landscape ingestion and hourly watchlist/decision checks. API callers can also invoke the services directly.

The Docker Compose defaults are for local development only. Ports are bound to loopback; change `POSTGRES_PASSWORD` before using the stack beyond a trusted local machine.

## Phase 1–8 capabilities

- **CVE intelligence:** `GET /api/v1/cve/{cve_id}` aggregates NVD, CVE.org, FIRST EPSS, CISA KEV, OSV.dev, CVEFeed.io, GitHub Advisories, and ENISA EUVD. CVSS prefers NVD data and falls back to CVEFeed when NVD has no score. CVEFeed's [public lookup](https://docs.cvefeed.io/api/) needs no token; its anonymous limit is respected by the configurable `CVEFEED_REQUEST_INTERVAL_SECONDS` (4.1 seconds by default).
- **Exports:** `GET /api/v1/cves/export.xlsx` exports the stored CVE database and source evidence; repeat `cve_ids` query parameters to export a subset.
- **Risk scoring:** `POST /api/v1/risk/recalculate`, `GET /api/v1/vulnerabilities/ranked`. Scoring policy is configured in `risk-policy.yaml` (or JSON through `RISK_POLICY_PATH`).
- **Landscape:** `GET /api/v1/landscape/summary`, `/epss-movers`, and `/weekly-digest`.
- **Dependencies:** `POST /api/v1/scan/dependencies` accepts a manifest or CycloneDX/SPDX JSON; `cve-intel scan-deps <path>` scans locally and can write an enriched CycloneDX file with `--cyclonedx-output`.
- **Remediation:** `POST /api/v1/remediation/runbook` returns JSON and Markdown. `POST /api/v1/remediation/decisions` records `Accepted`, `Mitigated`, `Scheduled`, or `False Positive` decisions.
- **Assets:** `POST /api/v1/assets/inventory` imports software inventories; `/assets/container-image` inspects Docker/OCI tar archives without extracting them. `cve-intel assets collect` runs explicit read-only OS inventory collectors.
- **Indicators:** `POST /api/v1/investigate` and `cve-intel investigate <indicator>` query configured VirusTotal, AbuseIPDB, GreyNoise, Shodan, MalwareBazaar, ThreatFox, URLScan, CIRCL hashlookup, and crt.sh sources.
- **Watchlists and alerts:** `POST/GET /api/v1/watchlists`, `GET /api/v1/decisions/stale`, and `POST /api/v1/notifications/send`. Dispatchers support SMTP, Slack, Teams, Mattermost, and HMAC-signed webhooks.

## Web dashboard

The Next.js dashboard uses the local FastAPI REST API through a same-origin rewrite at `/api/backend`; no browser API key or authentication token is required. It supports multi-CVE searches (up to 20 IDs per search), Excel downloads for current results or the full stored database, and web forms for dependency scans and indicator investigations. These are REST-backed application actions, not a general shell. The API server must be running, and database-backed views require PostgreSQL and the migrations to be ready. Keep the unauthenticated API bound to a trusted local network; do not expose it publicly without adding authentication and access controls.

CVE results include affected products and versions when present in NVD/OSV evidence, source-linked references, and a remediation lookup for public vendor and distribution advisories. Provide the product/package, installed version, and platform to request a runbook. Verification commands are informational and are never executed by the application.

## Safety and configuration

HTTP clients honor `HTTP_PROXY`/`HTTPS_PROXY`, use `VERIFY_SSL=true` by default, cache provider responses in Redis with TTLs, and retry transient failures with exponential backoff. NVD throttling defaults to six seconds and is configurable. Package queries are batched in groups of at most 100; provider concurrency is bounded.

Local asset collection uses read-only registry/CIM and package-list operations, is only run by the explicit `assets collect` CLI command, and never requests elevation. Container archives are inspected in memory and are not extracted. Remediation runbooks only document commands; the service never executes remediation or verification commands.

Risk policy weights use normalized CVSS, EPSS, KEV, and public exploit signals. Missing signals are excluded from the weighted denominator. KEV override, confidence/freshness, boosters, and the `Patch Now` threshold are policy-controlled. Risk scores are prioritization aids, not deployment-specific security guarantees.
