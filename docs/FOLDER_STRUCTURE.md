# Folder Structure

```text
backend/
├── app/
│   ├── api/
│   │   └── v1/
│   ├── core/
│   ├── db/
│   ├── integrations/
│   ├── models/
│   ├── modules/
│   │   ├── assets/
│   │   ├── findings/
│   │   ├── reports/
│   │   ├── scans/
│   │   ├── tenants/
│   │   └── users/
│   ├── schemas/
│   ├── services/
│   ├── tests/
│   └── worker/
├── Dockerfile
├── requirements.txt
└── .env.example

frontend/
├── public/
├── src/
│   ├── app/
│   ├── components/
│   │   └── ui/
│   ├── config/
│   ├── features/
│   ├── hooks/
│   ├── lib/
│   ├── styles/
│   └── types/
├── Dockerfile
├── package.json
├── tsconfig.json
└── .env.example

infra/
├── docker/
└── postgres/

docs/
├── ARCHITECTURE.md
└── FOLDER_STRUCTURE.md
```

## Conventions

- `app/api/v1` contains versioned FastAPI route registration.
- `app/core` contains configuration and cross-cutting runtime settings.
- `app/db` contains database sessions, migrations, and persistence helpers.
- `app/models` contains SQLAlchemy ORM models.
- `app/modules` contains business domains.
- `app/modules/scans` contains safe passive scanning modules and scanner policy enforcement.
- `app/schemas` contains Pydantic request and response schemas.
- `app/services` contains application business operations.
- `app/worker` contains Celery configuration and future background task entry points.
- `frontend/src/features` mirrors product domains when UI features are added.
- `frontend/src/lib` contains shared client utilities.
- `frontend/src/components/ui` contains shadcn/ui-style primitives.
- `infra` is reserved for deployment and infrastructure assets.
