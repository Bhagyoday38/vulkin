# CVE Intel dashboard

This Next.js dashboard reads from the local FastAPI REST API. It does not store or request API credentials in the browser.

## Run locally

1. Start PostgreSQL and Redis from the repository root, apply Alembic migrations, and start the API on port 8000.
2. Copy `.env.example` to `.env.local`; set `API_SERVER_URL` if the API is hosted somewhere other than `http://127.0.0.1:8000`.
3. In PowerShell, run `npm.cmd install` and `npm.cmd run dev` from this directory (`npm install` and `npm run dev` in shells where the `npm` script is enabled).
4. Open `http://localhost:3000`.

The dashboard calls the API through `/api/backend` so browser requests remain same-origin. It shows API, database-backed data, and CVE lookup errors in the page instead of failing silently.

CVE results show affected product/version evidence and source-linked references when providers return them. Use **Find remediation** to query public vendor and distribution advisories with the product/package, installed version, and platform. Any verification commands shown are read-only suggestions and are not executed. Result transitions respect the operating system's reduced-motion preference.

Enter up to 20 CVE IDs separated by spaces, commas, or new lines to search multiple records. Export the current results or the full stored CVE database as an Excel workbook, including source evidence. The CLI tools section exposes the existing dependency-scan and indicator-investigation workflows through REST forms; it does not run shell commands in the browser or on the API host.
