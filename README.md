# SecuScan AI

SecuScan AI is a modern cybersecurity SaaS scaffold with an authenticated dashboard, FastAPI backend, safe passive scanning modules, Docker services, environment templates, and clean project setup.

## Stack

- Frontend: Next.js, TailwindCSS, Recharts, Framer Motion
- Backend: FastAPI
- Database: PostgreSQL
- Queue: Redis + Celery
- Runtime: Docker Compose

## Repository Layout

```text
.
|-- backend/              # FastAPI API, Celery worker, database setup
|-- frontend/             # Next.js application shell
|-- infra/                # Infrastructure notes and future deployment assets
|-- docs/                 # Architecture and project documentation
|-- docker-compose.yml    # Local service orchestration
|-- .env.example          # Root environment template used by Docker Compose
`-- README.md
```

## Quick Start

1. Copy the root environment file:

```bash
cp .env.example .env
```

2. Start the platform:

```bash
docker compose up --build
```

To include OWASP ZAP for passive alert collection:

```bash
docker compose --profile security-tools up --build
```

3. Open the services:

- Frontend: http://localhost:3000
- Backend API: http://localhost:8000
- Backend docs: http://localhost:8000/docs
- PostgreSQL: localhost:5432
- Redis: localhost:6379

## Local Development

Backend:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Run backend tests:

```bash
cd backend
pip install -r requirements-dev.txt
pytest
```

Run an auth smoke test against a running backend:

```bash
cd backend
python scripts/test_auth_flow.py
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

Worker:

```bash
cd backend
celery -A app.worker.celery_app.celery_app worker --loglevel=info
```

## Current Scope

Created:

- Monorepo folder structure
- FastAPI backend with async REST structure
- JWT authentication and password hashing
- PostgreSQL-backed user and scan models
- Authenticated scan record endpoints
- Safe passive scanning modules
- Optional OWASP ZAP passive-alert integration
- Next.js frontend dashboard
- TailwindCSS and shadcn/ui-style component setup
- Login/register page
- Authenticated dashboard with scan submission and scan history
- Responsive SaaS dashboard with sticky nav, collapsible sidebar, analytics charts, score cards, filtering, pagination, and visual scan results
- EASM intelligence modules for JavaScript secrets/endpoints, sensitive file exposure, admin panel discovery, cloud/SaaS signals, and AI-style local summaries
- Security scoring with grade and risk level
- PDF scan report export
- Recurring scan schedule API and UI
- Organization/workspace fields and role-ready user model
- SMTP-backed scan completion notification hook
- Celery worker shell
- PostgreSQL and Redis Docker services
- Environment variable templates
- Architecture documentation

Not created:

- Asset inventory workflows
- Billing
- Tenant management
- Production deployment manifests
- Active scanners, exploitation, brute force, fuzzing, malware, persistence, credential access, destructive checks, or denial-of-service checks

## Backend API

Base path: `/api/v1`

- `GET /health`
- `POST /auth/register`
- `POST /auth/login`
- `GET /users/me`
- `POST /scans`
- `GET /scans`
- `GET /scans/{scan_id}`
- `POST /scans/{scan_id}/run-safe`
- `POST /scans/{scan_id}/screenshot`
- `GET /scans/{scan_id}/report.pdf`
- `POST /scans/schedules`
- `GET /scans/schedules`

Safe scan modules currently include HTTP header analysis, SSL/TLS analysis, CSP, cookies, CORS, JavaScript intelligence, sensitive file checks, admin/login panel discovery, robots.txt, sitemap.xml, email security records, DNS, technology fingerprinting, cloud/SaaS detection, public metadata enrichment, passive CVE metadata, CDN/WAF signals, favicon hashing, optional screenshot capture, passive vulnerability summarization, and optional OWASP ZAP passive-alert collection. They do not perform malware activity, persistence, credential theft, destructive exploitation, brute force, fuzzing, or denial of service.

## Frontend Routes

- `/login`: sign in or create an account
- `/dashboard`: authenticated cybersecurity dashboard

The dashboard stores the JWT in browser local storage for local development and sends it as a bearer token to the FastAPI backend.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Folder Structure](docs/FOLDER_STRUCTURE.md)
