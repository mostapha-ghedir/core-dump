from fastapi import APIRouter, Depends, BackgroundTasks, HTTPException
from fastapi.responses import JSONResponse, FileResponse
from sqlalchemy.orm import Session
import json
import logging
import asyncio
import os
from datetime import datetime

from .Analyzer_rout import manager # إعادة استخدام مدير WebSocket
from backend.forensics_engine.acquisition.agent import AcquisitionAgent
from backend.forensics_engine.acquisition.schemas import AcquisitionRequest, AcquisitionResult
from backend.forensics_engine.analyzer.schemas import AnalysisProgress
from backend.app.model.forensics_db import get_db, Analysis

router = APIRouter(prefix="/acquisition", tags=["Acquisition"])

def run_acquisition_task(request: AcquisitionRequest, main_loop: asyncio.AbstractEventLoop):
    """
    مهمة تعمل في الخلفية لتنفيذ الالتقاط دون حجب الخادم.
    """
    def progress_callback(progress: AnalysisProgress):
        """دالة لإرسال التحديثات إلى الواجهة الأمامية."""
        # استخدام Loop الرئيسي لإرسال البيانات بشكل آمن من الـ Thread
        asyncio.run_coroutine_threadsafe(manager.send_progress(request.client_id, progress.model_dump()), main_loop)

    agent = AcquisitionAgent(progress_callback=progress_callback)
    
    if request.mode == "light":
        result = agent.run_light_mode()
    elif request.mode == "heavy":
        result = agent.run_heavy_mode()
    else:
        result = {"status": "failed", "message": "Invalid acquisition mode."}
    
    # إرسال النتيجة النهائية
    try:
        final_progress = AnalysisProgress(stage="final_result", percentage=100, message=json.dumps(result))
        progress_callback(final_progress)
    except Exception as e:
        print(f"Error sending final result: {e}")

    # حفظ النتيجة في قاعدة البيانات
    try:
        from backend.app.model.forensics_db import SessionLocal
        db = SessionLocal()
        db_analysis = Analysis(
            analysis_name=f"Acquisition_{request.mode}_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
            analysis_type="acquisition_light" if request.mode == "light" else "acquisition_heavy",
            original_filename=os.path.basename(result.get("file_path", "")),
            file_size=result.get("file_size", 0),
            file_path=result.get("file_path", ""),
            status="completed" if result.get("status") == "completed" else "failed",
            status_message=result.get("message", ""),
            created_at=datetime.now(),
            completed_at=datetime.now() if result.get("status") == "completed" else None,
        )
        db.add(db_analysis)
        db.commit()
        db.close()
    except Exception as e:
        print(f"Error saving acquisition to database: {e}")

@router.post("/start")
async def start_acquisition(
    request: AcquisitionRequest,
    background_tasks: BackgroundTasks
):
    """
    يبدأ عملية التقاط (خفيفة أو ثقيلة) في الخلفية.
    """
    # الحصول على الـ Loop الحالي لتمريره للمهمة الخلفية
    main_loop = asyncio.get_running_loop()
    background_tasks.add_task(run_acquisition_task, request, main_loop)
    return JSONResponse(
        content={"message": f"Acquisition '{request.mode}' started in the background. Check logs for progress."},
        status_code=202 # Accepted
    )


@router.get("/list")
def list_acquisitions(db: Session = Depends(get_db)):
    """
    قائمة بجميع الالتقاطات المحفوظة في قاعدة البيانات.
    """
    try:
        acquisitions = db.query(Analysis).filter(
            Analysis.analysis_type.like("acquisition_%")
        ).order_by(Analysis.created_at.desc()).all()
        
        return [{
            "id": a.id,
            "analysis_name": a.analysis_name,
            "analysis_type": a.analysis_type,
            "original_filename": a.original_filename,
            "file_size": a.file_size,
            "file_path": a.file_path,
            "status": a.status,
            "created_at": a.created_at.isoformat() if a.created_at else None,
            "completed_at": a.completed_at.isoformat() if a.completed_at else None,
        } for a in acquisitions]
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


@router.get("/history")
def get_acquisition_history(
    skip: int = 0,
    limit: int = 10,
    db: Session = Depends(get_db)
):
    """
    قائمة الالتقاطات مع تقسيم الصفحات.
    """
    try:
        total_count = db.query(Analysis).filter(
            Analysis.analysis_type.like("acquisition_%")
        ).count()
        
        acquisitions = db.query(Analysis).filter(
            Analysis.analysis_type.like("acquisition_%")
        ).order_by(Analysis.created_at.desc()).offset(skip).limit(limit).all()
        
        return {
            "total": total_count,
            "skip": skip,
            "limit": limit,
            "data": [{
                "id": a.id,
                "analysis_name": a.analysis_name,
                "analysis_type": a.analysis_type,
                "original_filename": a.original_filename,
                "file_size": a.file_size,
                "file_path": a.file_path,
                "status": a.status,
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "completed_at": a.completed_at.isoformat() if a.completed_at else None,
            } for a in acquisitions]
        }
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


@router.get("/download/{acquisition_id}")
def download_acquisition(acquisition_id: int, db: Session = Depends(get_db)):
    """
    تحميل ملف الالتقاط المحدد.
    """
    try:
        acquisition = db.query(Analysis).filter(Analysis.id == acquisition_id).first()
        if not acquisition:
            raise HTTPException(status_code=404, detail="Acquisition not found")
        
        if not acquisition.file_path or not os.path.exists(acquisition.file_path):
            raise HTTPException(status_code=404, detail="File not found on server")
        
        return FileResponse(
            acquisition.file_path,
            filename=acquisition.original_filename,
            media_type="application/octet-stream"
        )
    except HTTPException:
        raise
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


@router.delete("/{acquisition_id}")
def delete_acquisition(acquisition_id: int, db: Session = Depends(get_db)):
    """
    حذف الالتقاط المحدد.
    """
    try:
        acquisition = db.query(Analysis).filter(Analysis.id == acquisition_id).first()
        if not acquisition:
            raise HTTPException(status_code=404, detail="Acquisition not found")
        
        # حذف الملف الفعلي
        if acquisition.file_path and os.path.exists(acquisition.file_path):
            try:
                os.remove(acquisition.file_path)
            except Exception as e:
                print(f"Warning: Could not delete file: {e}")
        
        # حذف السجل من قاعدة البيانات
        db.delete(acquisition)
        db.commit()
        
        return {"message": "Acquisition deleted successfully", "id": acquisition_id}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        return JSONResponse({"error": str(e)}, status_code=500)


@router.post("/analyze/{acquisition_id}")
async def analyze_acquisition(acquisition_id: int, db: Session = Depends(get_db)):
    """
    تحليل الالتقاط المحدد (إرسال للتحليل).
    """
    try:
        acquisition = db.query(Analysis).filter(Analysis.id == acquisition_id).first()
        if not acquisition:
            raise HTTPException(status_code=404, detail="Acquisition not found")
        
        if not acquisition.file_path or not os.path.exists(acquisition.file_path):
            raise HTTPException(status_code=404, detail="File not found on server")
        
        # إنشاء تحليل جديد
        new_analysis = Analysis(
            analysis_name=f"Analysis_of_{acquisition.analysis_name}",
            analysis_type="memory" if acquisition.file_path.endswith(".json") else "raw_memory",
            original_filename=acquisition.original_filename,
            file_size=acquisition.file_size,
            file_path=acquisition.file_path,
            status="pending",
            created_at=datetime.now(),
        )
        db.add(new_analysis)
        db.commit()
        db.refresh(new_analysis)
        
        return {
            "message": "Acquisition sent for analysis",
            "analysis_id": new_analysis.id,
            "redirect_url": f"/result/{new_analysis.id}"
        }
    except HTTPException:
        raise
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)