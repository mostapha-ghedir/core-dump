# backend/forensics_engine/analyzer/extractors/process_extractor.py
from typing import List, Dict, Any
from collections import defaultdict
from backend.forensics_engine.analyzer.schemas import ProcessModel, HandleModel

class ProcessExtractor:
    """
    يستخرج معلومات العمليات ويربط البيانات المرتبطة بها مثل (Handles).
    """
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[ProcessModel]:
        processes_data = data.get("processes", [])
        handles_data = data.get("handles", [])  # <-- الحصول على قائمة المقابض الجديدة

        # 1. تجميع المقابض حسب معرّف العملية (PID) لسهولة البحث
        handles_by_pid = defaultdict(list)
        for h_data in handles_data:
            try:
                # The 'pid' is in the handle data from RawTransformer
                pid = h_data.get('pid')
                if pid is not None:
                    # نجمع البيانات الخام للمقابض
                    handles_by_pid[pid].append(h_data)
            except Exception:
                # تجاهل بيانات المقبض غير الصالحة
                continue

        # 2. إنشاء نماذج العمليات (ProcessModels) وربط المقابض بها
        processes = []
        for p_data in processes_data:
            try:
                pid = p_data.get('pid')
                
                # إنشاء نموذج العملية مباشرة من البيانات
                process = ProcessModel(**p_data)

                # ربط المقابض إذا كانت موجودة لهذا الـ PID
                if pid in handles_by_pid:
                    # الآن نقوم بتحويل بيانات المقابض الخام إلى نماذج HandleModel
                    process.handles = [HandleModel(**h) for h in handles_by_pid[pid]]
                
                processes.append(process)

            except Exception:
                # تجاهل بيانات العملية غير الصالحة
                continue
                
        return processes