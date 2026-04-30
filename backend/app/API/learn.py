from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, FileResponse
import os
from pathlib import Path

router = APIRouter()

# route بسيط لصفحة التعلم
@router.get("/learn", response_class=FileResponse)
async def get_learn_page():
    """
    عرض صفحة التعلم الثابتة (LearnPage.html)
    """
    # تحديد مسار ملف HTML
    file_path = os.path.join("frontend", "LearnPage.html")
    return FileResponse(file_path)