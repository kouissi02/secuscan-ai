from fastapi import APIRouter

from app.api.v1.routes import auth, monitoring, scans, users

router = APIRouter()


@router.get("/health", tags=["system"])
async def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "secuscan-ai-api"}


router.include_router(auth.router)
router.include_router(users.router)
router.include_router(scans.router)
router.include_router(monitoring.router)

api_router = router
