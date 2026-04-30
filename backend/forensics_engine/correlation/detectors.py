"""
Mapping Logic: Translates Analyzer Findings -> Story Steps
"""

class ThreatMapper:
    """maps technical indicators to story elements"""
    
    @staticmethod
    def map_indicator(category: str, indicator: dict) -> dict:
        """
        Returns { 'icon': str, 'label': str, 'text': str, 'type': str, 'severity': int, 'mitre': str }
        """
        desc = indicator.get('description', '') or indicator.get('rule', '') or "نشاط مشبوه"
        details = indicator.get('details', '')
        
        # Default values
        mapping = {
            "icon": "⚠️", "label": "تهديد مكتشف", "type": "proc", 
            "severity": 5, "mitre": "T1204"
        }

        if category == 'ransomware_indicators':
            mapping.update({
                "icon": "🔒", "label": "نشاط فدية (Ransomware)", "type": "crypto", 
                "severity": 10, "mitre": "T1486",
                "text": f"سلوك فيروس فدية: {desc}. محاولة تشفير ملفات أو تعديلها بشكل جماعي."
            })
        elif category == 'injection_indicators':
            mapping.update({
                "icon": "💉", "label": "حقن كود (Code Injection)", "type": "inject", 
                "severity": 8, "mitre": "T1055",
                "text": f"تم اكتشاف حقن كود خبيث في الذاكرة. {desc}"
            })
        elif category in ['rootkit_indicators', 'hidden_processes']:
            desc_lower = desc.lower()
            # FIX: Distinguish kernel callbacks from generic rootkit indicators
            if 'kernel callback' in desc_lower or 'callback' in desc_lower:
                mapping.update({
                    "icon": "🔔", "label": "Kernel Callback غير موثوق", "type": "rootkit",
                    "severity": 8, "mitre": "T1014",
                    "text": f"تسجيل Kernel Callback من وحدة غير موثوقة — أسلوب شائع للـ Rootkit. {desc}"
                })
            else:
                mapping.update({
                    "icon": "👑", "label": "Rootkit / إخفاء", "type": "rootkit",
                    "severity": 9, "mitre": "T1014",
                    "text": f"اكتشاف نشاط Rootkit أو عملية مخفية. {desc}"
                })
        elif category == 'device_driver_hiding':
             # Differentiate between Kernel and User mode high entropy
            mapping.update({
                "icon": "🧩", "label": "High Entropy / Packed", "type": "rootkit", 
                "severity": 6, "mitre": "T1027.002",
                "text": f"High entropy region detected. {desc}"
            })
        elif category == 'c2_indicators':
            mapping.update({
                "icon": "📡", "label": "اتصال قيادة (C2)", "type": "c2", 
                "severity": 8, "mitre": "T1071",
                "text": f"اتصال بخادم تحكم خارجي مشبوه. {desc}"
            })
        elif category == 'process_anomalies':
            mapping.update({
                "icon": "!", "label": "Process Anomaly", "type": "anomaly",
                "severity": 5, "mitre": "T1036",
                "text": f"Anomaly Behaviour is detected for the running process. {desc}"
            })
        elif category == 'handle_indicators':
            mapping.update({
                "icon": "🗝️", "label": "تلاعب بالمقابض (Handles)", "type": "handle",
                "severity": 7, "mitre": "T1574",
                "text": f"تلاعب غير مصرح به بمقابض النظام أو العمليات الأخرى. {desc}"
            })
        elif category == 'masquerading_indicators':
            mapping.update({
                "icon": "🎭", "label": "انتحال (Masquerading)", "type": "masquerade",
                "severity": 6, "mitre": "T1036",
                "text": f"العملية تنتحل هوية عملية نظام شرعية للتخفي. {desc}"
            })
        elif category == 'persistence_indicators':
            mapping.update({
                "icon": "🔄", "label": "تثبيت (Persistence)", "type": "persist",
                "severity": 7, "mitre": "T1547",
                "text": f"محاولة تثبيت البرمجية لتعمل تلقائياً مع بدء التشغيل. {desc}"
            })
        elif category == 'powershell_threats':
            mapping.update({
                "icon": "⌨️", "label": "هجوم PowerShell", "type": "proc", 
                "severity": 7, "mitre": "T1059.001",
                "text": f"تنفيذ أوامر PowerShell مشبوهة أو مشفرة. {desc}"
            })
        elif category == 'yarascan':
            rule = indicator.get('rule', 'Unknown')
            rule_lower = rule.lower()
            # Credential theft YARA rules
            if any(x in rule_lower for x in ['mimikatz', 'creddump', 'pwdump', 'lsass']):
                icon = "🔑"
                label = f"أداة سرقة بيانات: {rule}"
                mapping.update({
                    "icon": icon, "label": label, "type": "malware",
                    "severity": 9, "mitre": "T1003",
                    "text": f"تطابق مع قاعدة YARA لأداة سرقة بيانات اعتماد: {rule}."
                })
            # FIX: Rootkit/kernel-level YARA rules
            elif any(x in rule_lower for x in ['rootkit', 'ssdt', 'hook', 'dkom', 'hidden', 'kernel', 'driver']):
                mapping.update({
                    "icon": "👑", "label": f"Rootkit YARA: {rule}", "type": "rootkit",
                    "severity": 9, "mitre": "T1014",
                    "text": f"تطابق مع قاعدة YARA لكشف Rootkit / تعديل Kernel: {rule}. دليل قوي على وجود برمجية خبيثة في مستوى النواة."
                })
            # Ransomware YARA rules
            elif any(x in rule_lower for x in ['ransom', 'lockbit', 'ryuk', 'conti', 'revil', 'wannacry']):
                mapping.update({
                    "icon": "🔒", "label": f"Ransomware YARA: {rule}", "type": "crypto",
                    "severity": 10, "mitre": "T1486",
                    "text": f"تطابق مع قاعدة YARA لفيروس فدية: {rule}."
                })
            # LOLBin / download cradle YARA rules
            elif any(x in rule_lower for x in ['lolbin', 'certutil', 'encoded', 'download', 'cradle', 'ps_']):
                mapping.update({
                    "icon": "⌨️", "label": f"LOLBin / PowerShell YARA: {rule}", "type": "proc",
                    "severity": 7, "mitre": "T1059.001",
                    "text": f"تطابق مع قاعدة YARA للأدوات المعيشية (LOLBin) أو PowerShell الخبيث: {rule}."
                })
            else:
                mapping.update({
                    "icon": "🧬", "label": f"تطابق YARA: {rule}", "type": "malware",
                    "severity": 9, "mitre": "T1204",
                    "text": f"تطابق مع قاعدة YARA للبصمات الخبيثة: {rule}. هذا دليل قوي على وجود برمجية خبيثة معروفة."
                })
        elif category == 'credential_indicators':
            mapping.update({
                "icon": "🔑", "label": "سرقة بيانات (Credential Theft)", "type": "credential",
                "severity": 9, "mitre": "T1003",
                "text": f"محاولة لسرقة كلمات المرور أو استخراج بيانات الاعتماد. {desc}"
            })
        elif category == 'process_anomalies':
            mapping.update({
                "icon": "⚠️", "label": "سلوك شاذ (Anomaly)", "type": "anomaly", 
                "severity": 5, "mitre": "T1204",
                "text": f"سلوك غير طبيعي للعملية. {desc}"
            })
        elif category == 'defense_evasion_indicators':
            mapping.update({
                "icon": "🛡️", "label": "تعطيل حماية (Defense Evasion)", "type": "evasion",
                "severity": 8, "mitre": "T1562",
                "text": f"محاولة لتعطيل برامج الحماية أو مسح الآثار. {desc}"
            })
        elif category == 'lateral_movement_indicators':
            mapping.update({
                "icon": "🚪", "label": "حركة جانبية (Lateral Movement)", "type": "lateral",
                "severity": 8, "mitre": "T1021",
                "text": f"محاولة للانتقال إلى أجهزة أخرى في الشبكة. {desc}"
            })
        elif category == 'privilege_escalation_indicators':
            mapping.update({
                "icon": "🔼", "label": "تصعيد صلاحيات (PrivEsc)", "type": "privesc",
                "severity": 8, "mitre": "T1068",
                "text": f"محاولة للحصول على صلاحيات أعلى (Admin/System). {desc}"
            })
        elif category == 'exfiltration_indicators':
            mapping.update({
                "icon": "📤", "label": "تسريب بيانات (Exfiltration)", "type": "exfil",
                "severity": 9, "mitre": "T1048",
                "text": f"محاولة لسرقة ونقل البيانات خارج الشبكة. {desc}"
            })
        else:
            # Generic fallback
            mapping["text"] = f"{desc} {details}"

        return mapping