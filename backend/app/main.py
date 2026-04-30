# backend/app/main.py
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from backend.app.API import Analyzer_rout as Analyzer_routes
from backend.app.API import Raw_rout as Raw_routes
from backend.app.API import AI_rout as AI_routes
from backend.app.API import Report_rout as Report_routes
from backend.app.API import Acquisition_rout as Acquisition_routes
from backend.app.API import correlation_rout as correlation_routes
from backend.app.model.forensics_db import init_db
import os
from backend.app.API import learn as learn_routes  # أضف هذا السطر مع الـ imports الأخرى

from pathlib import Path

app = FastAPI(title="Memory Analyzer Web")


@app.on_event("startup")
def on_startup():
    init_db()


# ─────────────────────────────────────────
# صفحات HTML  ← مسارات مستقلة لا تتعارض مع الـ API
# ─────────────────────────────────────────

@app.get("/", response_class=FileResponse)
def serve_index():
    return FileResponse(os.path.join("frontend", "HomePage.html"))

@app.get("/home", response_class=FileResponse)
def serve_home():
    return FileResponse(os.path.join("frontend", "HomePage.html"))

@app.get("/analyzer", response_class=FileResponse)
def serve_analyzer():
    return FileResponse(os.path.join("frontend", "AnalyzerPage.html"))

@app.get("/acquisition", response_class=FileResponse)
def serve_acquisition():
    return FileResponse(os.path.join("frontend", "AcquisitionPage.html"))


# /result/{id}  →  HTML page
# /analyzer/result/{id}  →  API JSON  (معرّف في الـ router)
@app.get("/result/{analysis_id}", response_class=FileResponse)
def serve_result_page(analysis_id: int):
    return FileResponse(os.path.join("frontend", "AnalyzerResultPage.html"))

# /ai-analysis/{id}  →  AI Analysis HTML page
@app.get("/ai-analysis/{analysis_id}", response_class=FileResponse)
def serve_ai_result_page(analysis_id: str):
    return FileResponse(os.path.join("frontend", "AIAnalysisPage.html"))


# ─────────────────────────────────────────
# API Routes
# ─────────────────────────────────────────
app.include_router(Analyzer_routes.router)   # /analyzer/*  ← JSON files
app.include_router(Raw_routes.router)        # /raw/*       ← raw memory files
app.include_router(AI_routes.router)         # /api/ai/*    ← AI analysis
app.include_router(Report_routes.router)     # /report/*    ← Reports
app.include_router(Acquisition_routes.router) # /acquisition/* ← Live Capture
app.include_router(learn_routes.router)       # /learn        ← صفحة التعلم الثابتة
app.include_router(correlation_routes.router) # /analyze & /correlation.html
# ─────────────────────────────────────────
# Static Files
# ─────────────────────────────────────────
app.mount("/static", StaticFiles(directory="frontend"), name="static")
