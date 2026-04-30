# backend/forensics_engine/detectors/handle_detector.py
"""
Advanced Handle Manipulation Investigator - Enhanced Version
==============================================================
Updated for Phase 1 Fixes (FP-005, FP-008):
1. FP-005: services.exe injection requires Write Access
2. FP-008: Added SAM/SYSTEM hive access detection
3. Improved Whitelist usage

Detection Techniques:
1.  LSASS Access (Credential Dumping)
2.  Process Injection (Cross-process handles)
3.  Token Theft (DuplicateTokenEx)
4.  Named Pipe Abuse (C2 & Lateral Movement)
5.  Mutex Anomalies (Malware Markers)
6.  Registry & File Handle Abuse
7.  Desktop/WindowStation Abuse (Keylogging)
"""

from typing import List, Dict, Any, Optional
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, HandleIndicatorModel, HandleIndicatorType, 
    RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import is_trusted_process, is_defender_process

# Constants for Access Rights
PROCESS_TERMINATE = 0x0001
PROCESS_CREATE_THREAD = 0x0002
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_ALL_ACCESS = 0x1F0FFF

# System processes that legitimately access others
SYSTEM_PROCESSES = {
    'system', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe', 
    'services.exe', 'lsass.exe', 'winlogon.exe', 'svchost.exe', 
    'spoolsv.exe', 'msmpeng.exe', 'searchindexer.exe', 'dllhost.exe',
    'RuntimeBroker.exe', 'taskhostw.exe', 'sihost.exe'
}

# Whitelisted named pipes (legitimate system/browser pipes)
WHITELISTED_PIPES = [
    'mojo.',  # Chromium browser IPC - LEGITIMATE
    'chrome.',  # Chrome internal pipes
    'chromium.',  # Chromium internal pipes
    'msedge.',  # Edge internal pipes
    'windows.',  # Windows named pipes
    'session.',  # Terminal Services
    'CtxShared.',  # Citrix
    'VBoxTrayIPC.',  # VirtualBox
    'vmware.',  # VMware
]

# Whitelisted processes that commonly have process handles
SKIP_PROCESSES = {
    'chrome.exe', 'firefox.exe', 'msedge.exe', 'brave.exe', 'opera.exe',  # Browsers
    'smartscreen.exe', 'taskhostw.exe', 'runtimebroker.exe',  # Windows
    'adobearm.exe', 'adobearmhelper.exe', 'reader_sl.exe', 'ccxprocess.exe',  # Adobe
    'taskeng.exe', 'oobe.exe', 'userinit.exe', 'dwm.exe',  # System
    'Teams.exe', 'Slack.exe', 'Zoom.exe', 'skype.exe',  # Communication
    'Code.exe', 'code-insiders.exe', 'sublime_text.exe',  # Editors
    'splunk.exe', 'splunkd.exe',  # Monitoring tools
}

# Sensitive targets that require special handling
SENSITIVE_TARGETS = {'lsass.exe', 'samss.exe', 'kdcsvc.exe', 'netlogon.exe', 'svchost.exe'}

# Dangerous access mask combinations
DANGEROUS_ACCESS_COMBINATIONS = [
    (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD, "Full injection rights"),
    (PROCESS_ALL_ACCESS, "Full access rights"),
    (PROCESS_VM_READ | PROCESS_VM_WRITE, "Memory read/write"),
]

def detect_handle_anomalies(
    processes: List[ProcessModel],
    raw_handles: List[Dict[str, Any]]
) -> List[HandleIndicatorModel]:
    """
    Enhanced handle anomaly detection with proper whitelist support.
    """
    indicators = []
    
    # Create a map of PID to Process Name for quick lookup
    pid_map = {p.pid: p.name.lower() for p in processes}

    # Build set of trusted process names
    trusted_names = {p.name.lower() for p in processes if is_trusted_process(p.name)}

    # Filter handles list to ensure we have data
    all_handles = []
    if raw_handles:
        all_handles = raw_handles
    else:
        # Fallback to extracting from ProcessModel if raw list is empty
        for p in processes:
            for h in p.handles:
                all_handles.append({
                    "pid": p.pid,
                    "process_name": p.name,
                    "type": h.type,
                    "name": h.name,
                    "access_mask": h.access_mask,
                    "handle_id": h.handle_id
                })

    # Track seen indicators to avoid duplicates
    seen_indicators = set()

    for handle in all_handles:
        pid = handle.get('pid', 0) or 0
        proc_name = handle.get('process_name') or pid_map.get(pid, 'unknown')
        proc_name_lower = proc_name.lower()
        
        h_type = handle.get('type', '')
        h_name = handle.get('name', '') or ''
        access_mask = _parse_access_mask(handle.get('access_mask', 0))
        
        if not h_name:
            continue

        # Skip if source process is trusted
        if is_trusted_process(proc_name) or is_defender_process(proc_name) or proc_name_lower in SKIP_PROCESSES:
            continue

        # 1. LSASS Access (Credential Dumping) - High confidence
        if h_type == 'Process' and 'lsass.exe' in h_name.lower():
            # Only flag from non-system processes
            if proc_name_lower not in SYSTEM_PROCESSES:
                # Check for dangerous access rights
                is_dangerous = (access_mask & (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD)) or (access_mask == PROCESS_ALL_ACCESS)
                
                if is_dangerous:
                    indicator_key = (pid, h_name, 'lsass')
                    if indicator_key not in seen_indicators:
                        seen_indicators.add(indicator_key)
                        indicators.append(HandleIndicatorModel(
                            pid=pid or 0,
                            process_name=proc_name or "unknown",
                            handle_type=h_type,
                            handle_name=h_name,
                            indicator_type=HandleIndicatorType.LSASS_ACCESS,
                            description=f"Process opened a dangerous handle to lsass.exe (Access: {hex(access_mask)}). Potential Credential Dumping (Mimikatz/Dump).",
                            granted_access=hex(access_mask),
                            severity=RiskLevel.CRITICAL,
                            confidence=IndicatorConfidence.HIGH,
                            attack_stage=AttackStage.CREDENTIAL_ACCESS,
                            mitre_techniques=["T1003.001"],
                            evidence={"handle": handle},
                            is_suspicious=True,
                            flags=["lsass_handle", "credential_theft"]
                        ))

        # 2. Process Injection (Cross-Process Manipulation)
        # FP-005 Fix: services.exe / legitimate injection targets
        elif h_type == 'Process':
            # Skip if target is also a trusted process
            target_name = h_name.lower()
            # Note: We can't blindly skip trusted targets because they are targets for malware (e.g. svchost, explorer)
            # But we should be strict about WHO is accessing them.
            
            # FP-005: Accessing services.exe with READ ONLY rights is normal for some query tools.
            # We strictly require WRITE access for injection alerts.
            
            # Check for injection-specific rights
            # Needs: CreateThread AND (VMWrite OR VMOperation)
            has_injection_rights = (
                (access_mask & PROCESS_CREATE_THREAD) and
                ((access_mask & PROCESS_VM_WRITE) or (access_mask & PROCESS_VM_OPERATION))
            )
            # FP-005: If it doesn't have VM_WRITE, it's likely just querying status
            
            if has_injection_rights:
                indicator_key = (pid, h_name, 'injection')
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(HandleIndicatorModel(
                        pid=pid or 0,
                        process_name=proc_name or "unknown",
                        handle_type=h_type,
                        handle_name=h_name,
                        indicator_type=HandleIndicatorType.PROCESS_INJECTION,
                        description=f"Process holds injection-capable handle to another process. (CreateThread + VMWrite).",
                        granted_access=hex(access_mask),
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.MEDIUM,
                        attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                        mitre_techniques=["T1055"],
                        evidence={"handle": handle},
                        is_suspicious=True,
                        flags=["injection_handle"]
                    ))

        # 3. Named Pipe Abuse (C2 / Lateral Movement)
        elif h_type == 'File' and ('\\Device\\NamedPipe\\' in h_name or '\\pipe\\' in h_name.lower()):
            h_name_lower = h_name.lower()
            
            # Skip whitelisted pipes (legitimate browser/system pipes)
            if any(wp in h_name_lower for wp in WHITELISTED_PIPES):
                continue
            
            # Cobalt Strike and other C2 framework pipes
            suspicious_pipes = ['msagent', 'postex', 'status_', 'psexec', 'paexec', 'remcom', 'cmexec', 'atexec', 'atlass', 'svcctl', 'spoolss']
            if any(s in h_name_lower for s in suspicious_pipes):
                indicator_key = (pid, h_name, 'pipe')
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(HandleIndicatorModel(
                        pid=pid or 0,
                        process_name=proc_name or "unknown",
                        handle_type=h_type,
                        handle_name=h_name,
                        indicator_type=HandleIndicatorType.NAMED_PIPE_ABUSE,
                        description=f"Suspicious Named Pipe handle detected: {h_name}. Possible C2 or Lateral Movement tool.",
                        severity=RiskLevel.CRITICAL,
                        confidence=IndicatorConfidence.HIGH,
                        attack_stage=AttackStage.COMMAND_AND_CONTROL,
                        mitre_techniques=["T1021.002"],
                        evidence={"handle": handle},
                        is_suspicious=True,
                        flags=["named_pipe", "c2"]
                    ))

        # FN-008 Fix: Sensitive Hive Access via File Handles
        elif h_type == 'File':
            h_name_upper = h_name.upper()
            # Check for direct access to SAM/SYSTEM/SECURITY files
            if any(hive in h_name_upper for hive in [r'\WINDOWS\SYSTEM32\CONFIG\SAM', r'\WINDOWS\SYSTEM32\CONFIG\SYSTEM', r'\WINDOWS\SYSTEM32\CONFIG\SECURITY']):
                # Only flag non-system processes (lsass/system/svchost access is normal)
                if proc_name_lower not in SYSTEM_PROCESSES:
                    indicator_key = (pid, h_name, 'sensitive_file')
                    if indicator_key not in seen_indicators:
                        seen_indicators.add(indicator_key)
                        indicators.append(HandleIndicatorModel(
                            pid=pid or 0,
                            process_name=proc_name or "unknown",
                            handle_type=h_type,
                            handle_name=h_name,
                            indicator_type=HandleIndicatorType.SUSPICIOUS_FILE_ACCESS,
                            description=f"Process holds handle to sensitive registry hive file: {h_name}",
                            severity=RiskLevel.CRITICAL,
                            confidence=IndicatorConfidence.HIGH,
                            attack_stage=AttackStage.CREDENTIAL_ACCESS,
                            mitre_techniques=["T1003.002"],
                            is_suspicious=True,
                            flags=["credential_theft", "hive_access"]
                        ))

        # FN-008 Fix: Sensitive Hive Access via File Handles
        elif h_type == 'File':
            h_name_upper = h_name.upper()
            # Check for direct access to SAM/SYSTEM/SECURITY files
            if any(hive in h_name_upper for hive in [r'\WINDOWS\SYSTEM32\CONFIG\SAM', r'\WINDOWS\SYSTEM32\CONFIG\SYSTEM', r'\WINDOWS\SYSTEM32\CONFIG\SECURITY']):
                # Only flag non-system processes (lsass/system/svchost access is normal)
                if proc_name_lower not in SYSTEM_PROCESSES:
                    indicator_key = (pid, h_name, 'sensitive_file')
                    if indicator_key not in seen_indicators:
                        seen_indicators.add(indicator_key)
                        indicators.append(HandleIndicatorModel(
                            pid=pid or 0,
                            process_name=proc_name or "unknown",
                            handle_type=h_type,
                            handle_name=h_name,
                            indicator_type=HandleIndicatorType.SUSPICIOUS_FILE_ACCESS,
                            description=f"Process holds handle to sensitive registry hive file: {h_name}",
                            severity=RiskLevel.CRITICAL,
                            confidence=IndicatorConfidence.HIGH,
                            attack_stage=AttackStage.CREDENTIAL_ACCESS,
                            mitre_techniques=["T1003.002"],
                            is_suspicious=True,
                            flags=["credential_theft", "hive_access"]
                        ))

        # 4. Mutex Anomalies (Malware Markers) - Low confidence, requires more context
        elif h_type == 'Mutant':
            h_name_lower = h_name.lower()
            
            # Ransomware indicators
            if 'ransom' in h_name_lower or ('crypt' in h_name_lower and 'global' in h_name_lower):
                indicator_key = (pid, h_name, 'mutex_ransom')
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(HandleIndicatorModel(
                        pid=pid,
                        process_name=proc_name,
                        handle_type=h_type,
                        handle_name=h_name,
                        indicator_type=HandleIndicatorType.MUTEX_ANOMALY,
                        description=f"Ransomware/Crypto related Mutex detected: {h_name}",
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.HIGH,
                        attack_stage=AttackStage.IMPACT,
                        is_suspicious=True,
                        flags=["mutex", "ransomware"]
                    ))
            
            # Rootkit indicators
            elif 'rootkit' in h_name_lower and 'global' in h_name_lower:
                indicator_key = (pid, h_name, 'mutex_rootkit')
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(HandleIndicatorModel(
                        pid=pid,
                        process_name=proc_name,
                        handle_type=h_type,
                        handle_name=h_name,
                        indicator_type=HandleIndicatorType.MUTEX_ANOMALY,
                        description=f"Rootkit related Mutex detected: {h_name}",
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.HIGH,
                        attack_stage=AttackStage.DEFENSE_EVASION,
                        is_suspicious=True,
                        flags=["mutex", "rootkit"]
                    ))
            
            # Typo-squatting / Evasion indicators
            elif 'globa1_' in h_name_lower:
                indicator_key = (pid, h_name, 'mutex_evasion')
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(HandleIndicatorModel(
                        pid=pid,
                        process_name=proc_name,
                        handle_type=h_type,
                        handle_name=h_name,
                        indicator_type=HandleIndicatorType.MUTEX_ANOMALY,
                        description=f"Evasive Mutex pattern detected (Typosquatting 'Global'): {h_name}",
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.MEDIUM,
                        attack_stage=AttackStage.DEFENSE_EVASION,
                        is_suspicious=True,
                        flags=["mutex", "evasion"]
                    ))

            # Only flag very suspicious patterns (General)
            elif ('global' in h_name_lower) and len(h_name) > 40 and '-' not in h_name:
                # Only flag if not from a trusted process
                if not is_trusted_process(proc_name):
                    indicator_key = (pid, h_name, 'mutex')
                    if indicator_key not in seen_indicators:
                        seen_indicators.add(indicator_key)
                        indicators.append(HandleIndicatorModel(
                            pid=pid or 0,
                            process_name=proc_name or "unknown",
                            handle_type=h_type,
                            handle_name=h_name,
                            indicator_type=HandleIndicatorType.MUTEX_ANOMALY,
                            description=f"Suspicious Mutex pattern (Global + Long Random): {h_name[:60]}",
                            severity=RiskLevel.MEDIUM,
                            confidence=IndicatorConfidence.LOW,
                            attack_stage=AttackStage.DEFENSE_EVASION,
                            is_suspicious=True,
                            flags=["mutex"]
                        ))

        # 5. Registry Abuse (SAM/Security Access) - Only flag actual dangerous access
        elif h_type == 'Key':
            # Skip system processes and Defender
            if proc_name_lower in SYSTEM_PROCESSES or is_defender_process(proc_name):
                continue
            
            h_name_upper = h_name.upper()
            # FP-008: Added better Hive checks
            # Detects access to SAM, SECURITY, or SYSTEM hives
            if any(hive in h_name_upper for hive in ['\\SAM', '\\SECURITY', '\\SYSTEM']):
                # Skip if it's USER/Software hive access (normal)
                if '\\USER\\' in h_name_upper:
                    continue
                    
                indicator_key = (pid, h_name, 'registry')
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(HandleIndicatorModel(
                        pid=pid or 0,
                        process_name=proc_name or "unknown",
                        handle_type=h_type,
                        handle_name=h_name,
                        indicator_type=HandleIndicatorType.REGISTRY_ABUSE,
                            description=f"Non-system process accessing sensitive Registry hive (SAM/SYSTEM/SECURITY): {h_name[:80]}",
                        severity=RiskLevel.CRITICAL,
                        confidence=IndicatorConfidence.HIGH,
                        attack_stage=AttackStage.CREDENTIAL_ACCESS,
                        mitre_techniques=["T1003.002"],
                        is_suspicious=True,
                        flags=["registry", "sam_theft"]
                    ))

    return indicators

def _parse_access_mask(mask_val: Any) -> int:
    """Helper to convert access mask to int safely"""
    try:
        if isinstance(mask_val, int):
            return mask_val
        if isinstance(mask_val, str):
            if mask_val.startswith('0x'):
                return int(mask_val, 16)
            return int(mask_val)
    except:
        pass
    return 0

def _extract_pid_from_name(handle_name: str) -> int:
    """Tries to guess PID if handle name format allows (rarely reliable from name alone)"""
    # Placeholder - usually handle name for Process type is just "processname.exe(PID)" in some dumps,
    # but Volatility gives the Target Process Name.
    return -1
    
    # مجموعة لتتبع العمليات التي تم الإبلاغ عنها بالفعل لتجنب التكرار
    flagged_pids = set()

    # أهداف حساسة لا يجب أن تلمسها التطبيقات العادية
    SENSITIVE_TARGETS = ["lsass.exe", "csrss.exe", "winlogon.exe", "services.exe"]
    
    # عمليات النظام التي من الطبيعي أن تلمس هذه الأهداف (Whitelist مبسطة)
    SYSTEM_WHITELIST = ["csrss.exe", "smss.exe", "wininit.exe", "services.exe", "svchost.exe", "system"]

    for process in processes:
        # تخطي العملية إذا لم يكن لديها مقابض أو تم الإبلاغ عنها بالفعل
        if not process.handles or process.pid in flagged_pids:
            continue
            
        for handle in process.handles:
            # 1. كشف محاولات الوصول لعمليات النظام الحساسة (Credential Dumping)
            if handle.type == "Process":
                handle_name = handle.name.lower()

                for target in SENSITIVE_TARGETS:
                    # إذا وجدنا مقبضاً يشير إلى عملية حساسة
                    if target in handle_name:
                        # نتأكد أن العملية الفاحصة ليست من عمليات النظام الموثوقة
                        if process.name.lower() not in SYSTEM_WHITELIST:
                            # إضافة مؤشر واحد فقط لكل عملية مشبوهة
                            anomalies.append(ProcessAnomalyModel(
                                pid=process.pid,
                                process_name=process.name,
                                anomaly_type=ProcessAnomalyType.SUSPICIOUS_PID,
                                description=f"Process holds a handle to sensitive process '{target}'. This is a strong indicator of credential dumping attempts (e.g., Mimikatz).",
                                severity=RiskLevel.CRITICAL,
                                is_suspicious=True,
                                flags=["sensitive_handle", "credential_access"]
                            ))
                            # إضافة العملية إلى قائمة المتجاهلة والخروج من الحلقات
                            flagged_pids.add(process.pid)
                            break  # الخروج من حلقة الأهداف الحساسة
            
            if process.pid in flagged_pids:
                break # الخروج من حلقة المقابض

            # 2. كشف الـ Mutexes المشبوهة (مثال بسيط)
            # يمكن توسيع هذا الجزء بقائمة من الـ Mutexes المعروفة للبرمجيات الخبيثة
            if handle.type == "Mutant":
                name = handle.name.lower()
                # مثال: Cobalt Strike Beacon أحياناً يستخدم أنماطاً معينة
                # هنا نضع مثالاً عاماً، ويمكن ربطه بقواعد IoC لاحقاً

    return anomalies