from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
import os
from backend.forensics_engine.correlation.schemas import RawDump, CorrelationResult
from backend.forensics_engine.correlation.engine import CorrelationEngine

router = APIRouter()

FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "frontend"))

@router.get("/correlation.html", response_class=FileResponse)
async def get_correlation_page():
    return FileResponse(os.path.join(FRONTEND_DIR, "correlation.html"))

@router.post("/analyze", response_model=CorrelationResult)
async def analyze_trace(data: RawDump):
    """
    Endpoint receives raw analysis data (Processes, Actions, Network)
    and returns a structured story/correlation for the frontend dashboard.
    """
    try:
        # ─── DIRECT MAPPING ───
        # الآن نستفيد من النتائج الذكية (Indicators) القادمة مباشرة من المحلل
        # بدلاً من إعادة اختراع العجلة بمحاولات كشف بدائية هنا.
        # CorrelationEngine الآن وظيفته "الربط والسرد" فقط وليس الكشف.
        
        # ─── RUN ENGINE ───
        engine = CorrelationEngine()
        result = engine.process_dump(data)
        return result
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))