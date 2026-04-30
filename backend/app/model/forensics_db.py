from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text, Float, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import os

Base = declarative_base()


class Analysis(Base):
    __tablename__ = "analyses"

    id                       = Column(Integer, primary_key=True, autoincrement=True)
    analysis_name            = Column(String(255), nullable=False)
    analysis_type            = Column(String(50),  nullable=False)

    original_filename        = Column(String(255), nullable=True)
    file_size                = Column(Integer,      nullable=True)
    file_path                = Column(String(500),  nullable=True)

    status                   = Column(String(20),  nullable=False, default="pending")
    status_message           = Column(Text,         nullable=True)

    created_at               = Column(DateTime, default=datetime.utcnow, nullable=False)
    started_at               = Column(DateTime, nullable=True)
    completed_at             = Column(DateTime, nullable=True)
    duration_seconds         = Column(Float,    nullable=True)   # ← Float بدل Integer

    # ✅ results يحتوي على الـ JSON الكامل القادم من MemoryAnalyzer
    results                  = Column(JSON, nullable=True)
    raw_results              = Column(JSON, nullable=True)

    total_processes          = Column(Integer, default=0)
    total_network_connections= Column(Integer, default=0)
    total_dlls               = Column(Integer, default=0)

    overall_risk_score       = Column(Float,   default=0.0)
    risk_level               = Column(String(20), default="low")

    # ------------------------------------------------------------------
    # to_dict الكامل – يُرجع كل ما تحتاجه صفحة التفاصيل
    # ------------------------------------------------------------------
    def to_dict(self):
        base = {
            "id":                        self.id,
            "scan_name":                 self.analysis_name,      # ← الاسم الذي تتوقعه الواجهة
            "analysis_name":             self.analysis_name,
            "analysis_type":             self.analysis_type,
            "original_filename":         self.original_filename,
            "file_size":                 self.file_size,
            "file_path":                 self.file_path,
            "status":                    self.status,
            "status_message":            self.status_message,
            "created_at":                self.created_at.isoformat()   if self.created_at   else None,
            "started_at":                self.started_at.isoformat()   if self.started_at   else None,
            "completed_at":              self.completed_at.isoformat()  if self.completed_at else None,
            "duration_seconds":          self.duration_seconds,
            "total_processes":           self.total_processes,
            "total_network_connections": self.total_network_connections,
            "total_dlls":                self.total_dlls,
            "overall_risk_score":        self.overall_risk_score,
            "risk_level":                self.risk_level,
        }

        # ✅ دمج نتائج التحليل الكاملة (processes, network_connections, dlls …)
        if self.results and isinstance(self.results, dict):
            # نبني metadata من الحقول المخزنة إذا لم تكن موجودة في results
            if "metadata" not in self.results:
                base["metadata"] = {
                    "source_file":      self.original_filename,
                    "duration_seconds": self.duration_seconds or 0,
                }
            if "threat_summary" not in self.results:
                base["threat_summary"] = {
                    "total_indicators":  0,
                    "risk_level":        self.risk_level,
                    "overall_risk_score": self.overall_risk_score,
                }
            # دمج كل مفاتيح results (تشمل processes, network_connections, dlls, …)
            base.update(self.results)

        # 🛡️ شبكة أمان: استرجاع البيانات الخام التي قد يتجاهلها المحلل
        # For RAW dumps, raw_results is the source. For JSON uploads, it's empty,
        # so we fall back to using the 'results' dict itself as a potential source.
        raw_data_source = self.raw_results if self.raw_results else self.results

        if raw_data_source and isinstance(raw_data_source, dict):
            # استعادة القوائم التي قد يستهلكها المحلل
            for key in ["handles", "autoruns", "services"]:
                # إذا كانت القائمة مفقودة أو فارغة في النتائج المعالجة، نحاول جلبها من الخام
                if key not in base or not base[key]:
                    print(f"pull {key} from raw source")
                    if key in raw_data_source and raw_data_source[key]:
                        base[key] = raw_data_source[key]
            
            # معالجة خاصة للسجل لضمان العرض في الواجهة
            # Check both 'registry' (raw name) and 'registry_keys' (canonical name)
            if not base.get("registry_keys"):
                if raw_data_source.get("registry"):
                     base["registry_keys"] = raw_data_source.get("registry")
                elif raw_data_source.get("registry_keys"):
                     base["registry_keys"] = raw_data_source.get("registry_keys")

        # ضمان وجود المفاتيح الأساسية دائماً حتى لو results فارغة
        base.setdefault("metadata", {
            "source_file":      self.original_filename,
            "duration_seconds": self.duration_seconds or 0,
        })
        base.setdefault("threat_summary", {
            "total_indicators":   0,
            "risk_level":         self.risk_level,
            "overall_risk_score": self.overall_risk_score,
        })
        base.setdefault("processes",            [])
        base.setdefault("network_connections",  [])
        base.setdefault("dlls",                 [])
        base.setdefault("handles",              []) # Ensure handles exists
        base.setdefault("registry_keys",        []) # Ensure registry_keys exists
        base.setdefault("autoruns",             []) # Ensure autoruns exists
        base.setdefault("entropy_regions",      [])
        base.setdefault("suspicious_strings",   [])
        
        # New fields for enhanced analysis
        base.setdefault("vad_regions",          [])
        base.setdefault("threads",              [])
        base.setdefault("hidden_processes",     [])

        
        # Ensure all raw artifacts are exposed for the frontend table view
        base.setdefault("ssdt_entries",         []) # SSDT
        base.setdefault("kernel_timers",        []) # Timers
        base.setdefault("drivers",              [])
        base.setdefault("pool_tags",             [])
        base.setdefault("scheduled_tasks",      [])
        base.setdefault("wmi_subscriptions",    [])
        base.setdefault("network_sockets",      [])
        base.setdefault("dns_cache",            [])
        base.setdefault("arp_cache",            [])
        base.setdefault("psscan",               []) # Raw psscan
        base.setdefault("ldrmodules",           []) # Raw ldrmodules
        
        base.setdefault("shimcache",            [])
        base.setdefault("userassist",           [])
        base.setdefault("modules",              [])
        base.setdefault("callbacks",            [])
        
        # Deep Forensics Fields
        base.setdefault("timeline",             []) # System Timeline
        base.setdefault("privileges",           []) # User Privileges
        base.setdefault("mft",                  []) # Deleted/Active Files
        base.setdefault("idt",                  []) # Kernel Hooks
        base.setdefault("gdt",                  []) # Kernel Hooks

        # New advanced plugins
        base.setdefault("modscan",             [])
        base.setdefault("filescan",            [])
        base.setdefault("yarascan",            [])
        base.setdefault("mbrscan",             [])
        base.setdefault("timeline_events",      [])
        base.setdefault("crypto_materials",     [])
        
        return base


# ──────────────────────────────────────────────
# إعداد قاعدة البيانات
# ──────────────────────────────────────────────
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./forensics.db")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {},
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """إنشاء الجداول إذا لم تكن موجودة (آمن للاستدعاء في كل تشغيل)."""
    Base.metadata.create_all(bind=engine)