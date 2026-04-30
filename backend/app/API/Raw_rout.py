# backend/app/API/Raw_rout.py
from fastapi import APIRouter, UploadFile, File, Form, Depends, BackgroundTasks
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from backend.app.model.forensics_db import get_db, Analysis
from backend.app.API.Analyzer_rout import run_analysis_background
from backend.forensics_engine.transformer.raw_transformer import SUPPORTED_EXTENSIONS
import os
import asyncio
import traceback
from datetime import datetime

router = APIRouter(prefix="/raw", tags=["Raw Analysis"])

RAW_UPLOAD_DIR = os.path.join(os.getcwd(), "uploads", "raw")
os.makedirs(RAW_UPLOAD_DIR, exist_ok=True)

@router.post("/upload")
async def upload_raw_analysis(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    analysis_name: str = Form(...),
    client_id: str = Form(None),
    db: Session = Depends(get_db),
):
    """
    Endpoint for uploading raw memory dumps.
    Restored to use background tasks to prevent server blocking.
    """
    try:
        # 1. Validate extension
        ext = os.path.splitext(file.filename)[1].lower()
        if ext not in SUPPORTED_EXTENSIONS:
             return JSONResponse(
                 {"error": f"Unsupported file type: {ext}", "details": f"Supported: {', '.join(SUPPORTED_EXTENSIONS)}"}, 
                 status_code=400
             )

        # 2. Save file
        timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        save_path = os.path.join(RAW_UPLOAD_DIR, f"{timestamp}_{file.filename}")
        
        try:
            # Use chunked write for large files
            with open(save_path, "wb") as f:
                while content := await file.read(1024 * 1024 * 10):  # 10MB chunks
                    f.write(content)
        except OSError as e:
            if e.errno == 28: # No space left on device
                # Clean up the partially written file
                if os.path.exists(save_path):
                    os.remove(save_path)
                return JSONResponse(
                    status_code=507, # Insufficient Storage
                    content={"error": "Insufficient Storage", "details": "No space left on device. Please free up disk space and try again."}
                )
            raise # Re-raise other OSErrors
        
        file_size = os.path.getsize(save_path)

        # 3. Create DB entry
        db_analysis = Analysis(
            analysis_name=analysis_name,
            analysis_type="raw_memory",
            original_filename=file.filename,
            file_size=file_size,
            file_path=save_path,
            status="pending",
            created_at=datetime.utcnow(),
        )
        db.add(db_analysis)
        db.commit()
        db.refresh(db_analysis)

        # 4. Start Background Task
        from backend.app.model.forensics_db import SessionLocal
        main_loop = asyncio.get_running_loop()
        
        background_tasks.add_task(
            run_analysis_background, 
            db_analysis.id, 
            save_path, 
            client_id, 
            SessionLocal, 
            main_loop
        )

        return {
            "message": "File uploaded, raw analysis started in background", 
            "id": db_analysis.id, 
            "status": "pending"
        }

    except Exception as e:
        tb = traceback.format_exc()
        return JSONResponse(
            {"error": "Unexpected server error", "details": str(e), "traceback": tb},
            status_code=500
        )