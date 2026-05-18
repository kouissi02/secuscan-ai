# SecuScan AI Architecture

## System Overview

SecuScan AI is structured as a service-oriented SaaS platform with a Next.js frontend, FastAPI backend, PostgreSQL persistence, Redis-backed Celery workers, and Docker Compose for local orchestration.

```text
User
  |
  v
Next.js frontend
  |
  v
FastAPI backend
  |-------------------> PostgreSQL
  |
  | enqueue jobs
  v
Redis broker
  |
  v
Celery workers
  |
  v
PostgreSQL / future scan storage
```

## Services

### Frontend

The frontend lives in `frontend/` and is responsible for the web application shell, future dashboard views, tenant workflows, authentication screens, and API client integration.

Current scope:

- Next.js project setup
- Environment-driven API base URL
- TailwindCSS setup
- shadcn/ui-style reusable UI components
- Login/register page
- Authenticated dashboard
- Scan submission form for records only
- Scan history view

### Backend API

The backend lives in `backend/` and exposes the future SecuScan AI API surface. It owns request validation, API routing, configuration, database access, and queue dispatch.

Current scope:

- FastAPI project setup
- Configuration loading
- API router structure
- Async PostgreSQL access through SQLAlchemy
- User and scan data models
- JWT authentication
- Password hashing
- Health, auth, users, and scan record endpoints
- Safe passive scanning modules
- Optional OWASP ZAP passive-alert integration

### PostgreSQL

PostgreSQL is the system of record for future tenants, users, assets, scan metadata, findings, reports, audit logs, and billing state.

Current scope:

- Docker service
- Connection string template
- Async SQLAlchemy engine and session dependency
- `users` and `scans` tables

### Redis and Celery

Redis is used as the Celery broker and result backend. Celery workers will eventually run long-running cybersecurity jobs outside the API request path.

Current scope:

- Redis Docker service
- Celery app setup
- Worker process wiring
- No scan tasks implemented

## Safe Scanning Policy

SecuScan AI only implements passive and low-impact security checks in this phase:

- HTTP security header analysis
- SSL/TLS certificate and protocol metadata analysis
- DNS record analysis
- Technology fingerprinting from headers and page metadata
- Passive vulnerability summarization
- OWASP ZAP passive alert collection from an existing ZAP instance

The scanner blocks local, private, loopback, reserved, multicast, and link-local targets. It does not include malware, persistence, credential theft, destructive exploitation, active exploitation, brute force, fuzzing, or denial-of-service behavior.

## Planned Domain Boundaries

These folders exist as placeholders for future implementation:

- `backend/app/modules/assets/`: asset inventory and ownership
- `backend/app/modules/scans/`: scan orchestration and scan records
- `backend/app/modules/findings/`: vulnerability and risk findings
- `backend/app/modules/reports/`: reports and exports
- `backend/app/modules/tenants/`: multi-tenant account boundaries
- `backend/app/modules/users/`: users, roles, and identity
- `backend/app/integrations/`: external security vendors and APIs

## Local Runtime

Docker Compose starts five services:

- `frontend`
- `backend`
- `worker`
- `postgres`
- `redis`

The optional `security-tools` profile also starts `zap` for OWASP ZAP passive-alert collection. ZAP is bound to localhost on the host and uses the `ZAP_API_KEY` environment variable.

The root `.env` file is shared by Docker Compose. Service-specific `.env.example` files document frontend and backend variables for direct local development.

## Security Notes

The backend now includes JWT authentication, password hashing, authenticated user dependencies, user-owned scan records, and environment-driven secrets.

Before production use, add tenant isolation, refresh-token rotation, rate limiting, audit logging, scanner safety controls, managed secrets, strict host policies, database migrations in CI/CD, and production-grade observability.
