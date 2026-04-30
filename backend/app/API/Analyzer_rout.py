from fastapi import APIRouter, UploadFile, File, Form, Depends, WebSocket, WebSocketDisconnect, BackgroundTasks, HTTPException, Request
from fastapi.responses import JSONResponse, HTMLResponse, FileResponse
from sqlalchemy.orm import Session
from backend.app.model.forensics_db import get_db, Analysis
from backend.forensics_engine.analyzer.analyzer import MemoryAnalyzer
from backend.forensics_engine.analyzer.schemas import AnalysisProgress
from backend.forensics_engine.analyzer.logger import AnalysisLogger
# --- استيراد المكونات اللازمة من RawTransformer ---
from backend.forensics_engine.transformer.raw_transformer import (
    RawTransformer,
    RawTransformerError,
    UnsupportedFileError,
    FileNotValidError,
    VolatilityNotInstalledError,
    VolatilitySymbolsError,
    SUPPORTED_EXTENSIONS as RAW_SUPPORTED_EXTENSIONS
)
import os
import shutil
import json
import traceback
import asyncio
from datetime import datetime
from typing import Dict, List

router = APIRouter(prefix="/analyzer", tags=["Analyzer"])

# تحديد مسار مجلد الواجهة الأمامية
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "frontend"))

UPLOAD_DIR = os.path.join(os.getcwd(), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# تعريف مجلد الرفع الخام أيضاً للتنظيف
RAW_UPLOAD_DIR = os.path.join(os.getcwd(), "uploads", "raw")

@router.get("/", response_class=HTMLResponse)
async def get_analyzer_page_root(request: Request):
    """
    يخدم صفحة عرض سجل التحليلات مباشرة.
    """
    return FileResponse(os.path.join(FRONTEND_DIR, "AnalyzerPage.html"))


# ─────────────────────────────────────────
# WebSocket Manager
# ─────────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[str, WebSocket] = {}

    async def connect(self, websocket: WebSocket, client_id: str):
        await websocket.accept()
        self.active_connections[client_id] = websocket

    def disconnect(self, client_id: str):
        if client_id in self.active_connections:
            del self.active_connections[client_id]

    async def send_progress(self, client_id: str, data: dict):
        if client_id in self.active_connections:
            try:
                await self.active_connections[client_id].send_json(data)
            except Exception:
                self.disconnect(client_id)

manager = ConnectionManager()

@router.websocket("/ws/{client_id}")
async def websocket_endpoint(websocket: WebSocket, client_id: str):
    await manager.connect(websocket, client_id)
    try:
        while True:
            await websocket.receive_text() # Keep connection alive
    except WebSocketDisconnect:
        manager.disconnect(client_id)

def run_analysis_background(analysis_id: int, file_path: str, client_id: str, db_session_factory, main_loop):
    """
    دالة تعمل في الخلفية لمعالجة الملف دون حجب السيرفر
    """
    # نحتاج لإنشاء جلسة DB جديدة لأن الجلسة الأصلية قد تكون أغلقت
    db = db_session_factory()
    
    # استرجاع السجل لتحديث حالته
    analysis_record = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis_record:
        return

    analysis_record.status = "processing"
    analysis_record.started_at = datetime.utcnow()
    db.commit()

    session_id = f"analysis_{analysis_id}"
    logger = AnalysisLogger(session_id)
    
    try:
        # دالة التحديث التي سيستدعيها المحلل
        def progress_callback(progress: AnalysisProgress):
            # 1. تسجيل في الملف
            msg = f"{progress.message}"
            logger.log(msg)
            
            # 2. إرسال للواجهة الأمامية عبر WebSocket (إذا وجد client_id)
            if client_id:
                # جدولة الإرسال على حلقة الأحداث الحالية بدلاً من بدء حلقة جديدة
                asyncio.run_coroutine_threadsafe(manager.send_progress(client_id, {
                    "stage": progress.stage,
                    "percentage": progress.percentage,
                    "message": msg,
                    "timestamp": datetime.now().strftime("%H:%M:%S")
                }), main_loop)
            
            # 3. تحديث حالة قاعدة البيانات في جلسة منفصلة لتجنب مشاكل التزامن
            # هذا يسمح للمستخدم برؤية التقدم حتى لو قام بتحديث الصفحة
            progress_db = None
            try:
                progress_db = db_session_factory()
                record_to_update = progress_db.query(Analysis).filter(Analysis.id == analysis_id).first()
                if record_to_update:
                    record_to_update.status_message = f"{msg} ({progress.percentage}%)"
                    progress_db.commit()
            except Exception as e:
                # لا نريد أن يتوقف التحليل بأكمله بسبب فشل تحديث التقدم
                print(f"⚠️ WARNING: Could not update progress in DB: {e}")
                if progress_db:
                    progress_db.rollback()
            finally:
                if progress_db:
                    progress_db.close()

        # تشغيل MemoryAnalyzer
        try:
            logger.log("تهيئة محرك التحليل (MemoryAnalyzer)...")
            
            # تحديد نوع البيانات بناءً على الامتداد
            data_to_analyze = None
            file_ext = os.path.splitext(file_path)[1].lower()

            # --- منطق موحد لمعالجة جميع أنواع الملفات ---
            if file_ext == '.json':
                progress_callback(AnalysisProgress(stage="initializing", percentage=5, message="Loading JSON data..."))
                with open(file_path, "r", encoding="utf-8") as f:
                    data_to_analyze = json.load(f)
            elif file_ext in RAW_SUPPORTED_EXTENSIONS:
                # --- هذا هو المنطق الجديد لمعالجة الملفات الخام ---
                # تم نقله من Raw_rout.py إلى هنا ليعمل في الخلفية
                progress_callback(AnalysisProgress(stage="transforming", percentage=5, message="Initializing Raw Transformer (Volatility)..."))
                transformer = RawTransformer(memory_path=file_path, progress_callback=progress_callback)
                
                # transform() ستقوم بتحديث التقدم من 5% إلى 90%
                data_to_analyze = transformer.transform()
                
                # إزالة التحذيرات قبل تمريرها للمحلل
                plugin_warnings = data_to_analyze.pop("_plugin_warnings", {})
                if plugin_warnings:
                    analysis_record.status_message = f"Plugin warnings: {list(plugin_warnings.keys())}"
                    db.commit()
            else:
                raise ValueError(f"Unsupported file type: {file_ext}")

            analyzer = MemoryAnalyzer(progress_callback=progress_callback) # المحلل سيعمل من 90% إلى 95%
            result = analyzer.analyze(data_to_analyze)
            logger.log("اكتمل التحليل بنجاح.")
            
            # تحويل النتيجة
            result_dict = result.model_dump(mode='json')

            # تحديث قاعدة البيانات
            analysis_record.status = "completed"
            analysis_record.completed_at = datetime.utcnow()
            analysis_record.duration_seconds = result.metadata.duration_seconds
            analysis_record.total_processes = len(result.processes)
            analysis_record.total_network_connections = len(result.network_connections)
            analysis_record.total_dlls = len(result.dlls)
            analysis_record.overall_risk_score = result.threat_summary.overall_risk_score
            analysis_record.risk_level = result.threat_summary.risk_level
            analysis_record.results = result_dict
            
            db.commit()

        except Exception as e:
            tb = traceback.format_exc()
            logger.log(f"فشل التحليل: {str(e)}", "ERROR")
            print("=== MemoryAnalyzer Error ===\n", tb)
            
            analysis_record.status = "failed"
            # تجنب الكتابة فوق رسالة الخطأ الأصلية إذا كانت موجودة
            error_message = str(e)
            if "IllegalStateChangeError" not in error_message:
                 analysis_record.status_message = error_message
            db.commit()
        
        logger.close()
        db.close()

    except Exception as e:
        logger.log(f"خطأ غير متوقع: {str(e)}", "ERROR")
        logger.close()
        if 'db' in locals(): db.close()


@router.post("/upload")
async def upload_analysis(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    analysis_name: str = Form(...),
    client_id: str = Form(None),
    db: Session = Depends(get_db),
):
    """
    رفع ملف جديد وبدء التحليل في الخلفية.
    """
    try:
        # 0. التحقق من الامتداد قبل الحفظ لتوفير الوقت
        ext = os.path.splitext(file.filename)[1].lower()
        if ext != '.json' and ext not in RAW_SUPPORTED_EXTENSIONS:
             return JSONResponse(
                 {"error": f"Unsupported file type: {ext}", "details": f"Supported: .json, {', '.join(RAW_SUPPORTED_EXTENSIONS)}"}, 
                 status_code=400
             )

        # 1. حفظ الملف فقط (عملية سريعة)
        session_id = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        save_path = os.path.join(UPLOAD_DIR, f"{session_id}_{file.filename}")
        
        try:
            # استخدام chunk size كبير لتحسين سرعة الكتابة للملفات الكبيرة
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

        # تحديد نوع التحليل بناءً على الامتداد
        analysis_type = "raw_memory" if ext in RAW_SUPPORTED_EXTENSIONS else "memory"

        # 2. إنشاء سجل مبدئي في قاعدة البيانات
        db_analysis = Analysis(
            analysis_name=analysis_name,
            analysis_type=analysis_type,
            original_filename=file.filename,
            file_size=file_size,
            file_path=save_path,
            status="pending", # الحالة المبدئية
            created_at=datetime.utcnow(),
        )
        db.add(db_analysis)
        db.commit()
        db.refresh(db_analysis)

        # 3. إرسال المهمة للخلفية
        # نمرر SessionLocal بدلاً من db session الحالية لأنها ستغلق بعد انتهاء الطلب
        from backend.app.model.forensics_db import SessionLocal
        main_loop = asyncio.get_running_loop()
        background_tasks.add_task(run_analysis_background, db_analysis.id, save_path, client_id, SessionLocal, main_loop)

        return {"message": "File uploaded, analysis started in background", "id": db_analysis.id, "status": "pending"}

    except Exception as e:
        tb = traceback.format_exc()
        return JSONResponse(
            {"error": "Unexpected server error", "details": str(e), "traceback": tb},
            status_code=500
        )

@router.post("/analyze_local")
async def analyze_local_file(
    background_tasks: BackgroundTasks,
    file_path: str = Form(...),
    analysis_name: str = Form(...),
    client_id: str = Form(None),
    db: Session = Depends(get_db),
):
    """
    تحليل ملف موجود مسبقاً على السيرفر (مثلاً ناتج عن Acquisition) دون إعادة رفعه.
    """
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="File not found on server")
        
    try:
        file_size = os.path.getsize(file_path)
        filename = os.path.basename(file_path)

        db_analysis = Analysis(
            analysis_name=analysis_name,
            analysis_type="raw_memory" if file_path.endswith(('.raw', '.dmp')) else "memory",
            original_filename=filename,
            file_size=file_size,
            file_path=file_path,
            status="pending",
            created_at=datetime.utcnow(),
        )
        db.add(db_analysis)
        db.commit()
        db.refresh(db_analysis)

        from backend.app.model.forensics_db import SessionLocal
        main_loop = asyncio.get_running_loop()
        background_tasks.add_task(run_analysis_background, db_analysis.id, file_path, client_id, SessionLocal, main_loop)

        return {"message": "Analysis started for local file", "id": db_analysis.id, "status": "pending"}
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)

@router.get("/list")
def list_analyses(
    db: Session = Depends(get_db)
):
    """
    نقطة نهاية للتوافق مع النسخ القديمة (ترجع قائمة مباشرة).
    """
    try:
        analyses = db.query(Analysis).order_by(Analysis.created_at.desc()).all()
        return [a.to_dict() for a in analyses]
    except Exception as e:
        return JSONResponse({"error": "Failed to fetch analyses", "details": str(e)}, status_code=500)

@router.get("/history")
def get_analysis_history(
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db)
):
    """
    نقطة نهاية جديدة تدعم تقسيم الصفحات (Pagination).
    """
    try:
        total_count = db.query(Analysis).count()
        analyses = db.query(Analysis).order_by(Analysis.created_at.desc()).offset(skip).limit(limit).all()
        
        return {
            "total": total_count,
            "skip": skip,
            "limit": limit,
            "data": [a.to_dict() for a in analyses]
        }
    except Exception as e:
        tb = traceback.format_exc()
        return JSONResponse({"error": "Failed to fetch analyses", "details": str(e)}, status_code=500)

@router.get("/page", response_class=HTMLResponse)
async def get_analyzer_page(request: Request):
    """
    يخدم صفحة عرض سجل التحليلات (AnalyzerPage.html).
    """
    return FileResponse(os.path.join(FRONTEND_DIR, "AnalyzerPage.html"))


@router.delete("/{analysis_id}")
def delete_analysis(analysis_id: int, db: Session = Depends(get_db)):
    print(f"[DELETE] Request received for analysis_id: {analysis_id}")
    try:
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if not analysis:
            print(f"[DELETE] Analysis {analysis_id} not found")
            raise HTTPException(status_code=404, detail="Analysis not found")
        
        print(f"[DELETE] Found analysis: {analysis.analysis_name}")
        
        # محاولة حذف الملف الفعلي من القرص لتوفير المساحة
        if analysis.file_path and os.path.exists(analysis.file_path):
            try:
                os.remove(analysis.file_path)
                print(f"[DELETE] File deleted: {analysis.file_path}")
            except Exception as e:
                print(f"Warning: Could not delete file {analysis.file_path}: {e}")
        
        # حذف السجل من قاعدة البيانات
        db.delete(analysis)
        db.commit()
        print(f"[DELETE] Analysis {analysis_id} deleted from DB")
        
        return {"message": "Analysis deleted successfully", "id": analysis_id}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        print(f"[DELETE] Error: {e}")
        return JSONResponse({"error": "Failed to delete analysis", "details": str(e)}, status_code=500)

@router.get("/result/{analysis_id}")
def get_analysis_result(analysis_id: int, db: Session = Depends(get_db)):
    try:
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        if not analysis:
            return JSONResponse({"error": "Analysis not found"}, status_code=404)
        return analysis.to_dict()
    except Exception as e:
        tb = traceback.format_exc()
        print("=== Result Error ===\n", tb)
        return JSONResponse({"error": "Failed to fetch result", "details": str(e)}, status_code=500)

@router.get("/report/{analysis_id}", response_class=HTMLResponse)
async def get_analysis_report_page(request: Request, analysis_id: int, db: Session = Depends(get_db)):
    """
    يخدم صفحة عرض النتائج التفصيلية (AnalyzerResultPage.html).
    """
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    
    return FileResponse(os.path.join(FRONTEND_DIR, "AnalyzerResultPage.html"))

@router.post("/maintenance/cleanup")
def cleanup_disk_space(db: Session = Depends(get_db)):
    """
    Emergency cleanup: Removes all uploaded files to free space.
    Useful when encountering 507 Insufficient Storage errors.
    """
    count = 0
    freed_bytes = 0
    
    target_dirs = [UPLOAD_DIR, RAW_UPLOAD_DIR]
    
    for directory in target_dirs:
        if not os.path.exists(directory): continue
        for root, dirs, files in os.walk(directory):
            for file in files:
                if file == ".gitkeep": continue
                path = os.path.join(root, file)
                try:
                    size = os.path.getsize(path)
                    os.remove(path)
                    freed_bytes += size
                    count += 1
                except Exception as e:
                    print(f"Error deleting {path}: {e}")
                
    return {
        "message": "Cleanup completed successfully", 
        "deleted_files": count, 
        "freed_space_mb": round(freed_bytes / (1024*1024), 2)
    }