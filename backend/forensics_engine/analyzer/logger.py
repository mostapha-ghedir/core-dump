import os
import logging
from datetime import datetime

class AnalysisLogger:
    """
    نظام تسجيل متقدم للتحليل الجنائي.
    يقوم بتسجيل الأحداث في ملفات نصية وطباعتها في التيرمينال.
    """
    
    def __init__(self, session_id: str):
        self.session_id = session_id
        
        # إنشاء مجلد السجلات إذا لم يكن موجوداً
        self.log_dir = os.path.join(os.getcwd(), "logs")
        os.makedirs(self.log_dir, exist_ok=True)
        
        # اسم ملف السجل
        self.log_file = os.path.join(self.log_dir, "system_analysis.log")
        
        # إعداد الـ Logger
        self.logger = logging.getLogger(f"analysis_{session_id}")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers = [] # تنظيف الهاندلرز القديمة لتجنب التكرار
        
        # إعداد الكتابة في الملف
        fh = logging.FileHandler(self.log_file, encoding='utf-8')
        formatter = logging.Formatter('[%(asctime)s] %(message)s', datefmt='%H:%M:%S')
        fh.setFormatter(formatter)
        self.logger.addHandler(fh)
        
        self.log("-" * 50)
        self.log(f"تم بدء الجلسة: {session_id}")

    def log(self, message: str, level: str = "INFO"):
        """تسجيل رسالة"""
        if level == "ERROR":
            self.logger.error(message)
            print(f"❌ [{datetime.now().strftime('%H:%M:%S')}] {message}")
        else:
            self.logger.info(message)
            print(f"📝 [{datetime.now().strftime('%H:%M:%S')}] {message}")

    def close(self):
        """إغلاق الملفات وتحرير الموارد"""
        self.log("تم إنهاء الجلسة.")
        handlers = self.logger.handlers[:]
        for handler in handlers:
            handler.close()
            self.logger.removeHandler(handler)
            
    def get_log_path(self):
        return self.log_file