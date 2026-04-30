from pydantic import BaseModel
from enum import Enum

class AcquisitionMode(str, Enum):
    """أنواع الالتقاط المدعومة."""
    LIGHT = "light"
    HEAVY = "heavy"

class AcquisitionRequest(BaseModel):
    """نموذج طلب بدء عملية التقاط."""
    mode: AcquisitionMode
    client_id: str

class AcquisitionResult(BaseModel):
    """نموذج نتيجة عملية الالتقاط."""
    status: str
    message: str
    file_path: str | None = None
    file_hash: str | None = None
    file_size: int | None = None