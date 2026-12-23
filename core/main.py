import logging

from fastapi import FastAPI, APIRouter, Depends, File, UploadFile, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from .frameworks import seed_all_frameworks, FRAMEWORK_NAMES
from engine import check_model_available
from .store import init_db
from .routers import upload, chat, report, engagements

from .attck_loader import load_attck_data

import os
import tempfile
from datetime import datetime
from .reports.models import SecurityReport
from .reports.pdf_report import render_pdf
from .structured import is_valid_mermaid
from .reports.charts import render_severity_chart, render_framework_chart
from .store import get_engagement
from contextlib import asynccontextmanager


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
router = APIRouter()

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing client/engagement database")
    init_db()

    logger.info("Seeding framework reference corpus: %s", FRAMEWORK_NAMES)
    seed_all_frameworks()

    warning = await check_model_available()
    if warning:
        logger.warning(warning)

    yield


app = FastAPI(title="Fortis — AI Cybersecurity Advisor", version="1.0.0", lifespan=lifespan)

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

app.include_router(engagements.router)
app.include_router(upload.router)
app.include_router(chat.router)
app.include_router(report.router)

@app.get("/health")
async def health():
    model_warning = await check_model_available()
    return {
        "status": "ok" if not model_warning else "degraded",
        "detail": model_warning,
        "frameworks_loaded": FRAMEWORK_NAMES,
    }