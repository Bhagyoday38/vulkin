from contextlib import asynccontextmanager

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI

from app.api.routes import router
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.services.landscape import sync_landscape
from app.services.watchlists import run_watchlist_diff

settings = get_settings()
scheduler = AsyncIOScheduler(timezone="UTC")


@asynccontextmanager
async def lifespan(_: FastAPI):
    if settings.enable_scheduler:
        scheduler.add_job(
            sync_landscape,
            "interval",
            hours=24,
            args=[SessionLocal],
            id="landscape-sync",
            replace_existing=True,
        )
        scheduler.add_job(
            run_watchlist_diff,
            "interval",
            hours=1,
            args=[SessionLocal],
            id="watchlist-diff",
            replace_existing=True,
        )
        scheduler.start()
    yield
    if scheduler.running:
        scheduler.shutdown(wait=False)

app = FastAPI(
    title="CVE Intelligence API",
    version="0.1.0",
    description="Local-first CVE intelligence aggregation API.",
    lifespan=lifespan,
)
app.include_router(router, prefix="/api/v1")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}

