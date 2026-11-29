from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api import storekeys
from api.aws import cloudtrail
from api.aws import s3
from detection.api import lifespan_pool, router as detection_router

app = FastAPI(
    title="CloudSentinel API",
    version="1.0.0",
    lifespan=lifespan_pool,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(
    storekeys.router,
    prefix="/api/v1"
)

app.include_router(
    cloudtrail.router,
    prefix="/api/v1"
)


app.include_router(
    s3.router,
    prefix="/api/v1"
)

app.include_router(
    detection_router,
    prefix="/api/v1"
)

@app.get("/")
async def root():

    return {
        "message": "CloudSentinel API",
        "version": "1.0.0"
    }

@app.get("/health")
async def health():

    return {
        "status": "ok"
    }