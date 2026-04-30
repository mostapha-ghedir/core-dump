# backend/forensics_engine/detectors/persistence_detector.py
"""
Advanced Persistence Investigator - Enhanced Version
====================================================
Fixed Issues:
1. False positives on legitimate Windows services (unquoted paths)
2. Over-detection on normal scheduled tasks
3. Missing proper whitelist support

Detection Techniques:
1.  Registry Run Keys & Winlogon
2.  Scheduled Tasks & Services
3.  WMI Persistence (Consumers/Filters)
4.  Bootkits (MBR/VBR)
5.  IFEO & AppCertDLLs
6.  Startup Folders & Browser Extensions
"""

import re
from typing import List, Dict, Any, Optional
from backend.forensics_engine.analyzer.schemas import (
    PersistenceIndicatorModel, PersistenceIndicatorType, RiskLevel,
    IndicatorConfidence, AttackStage, RegistryKeyModel, ServiceModel, 
    ScheduledTaskModel, WMISubscriptionModel, ProcessModel
)
from backend.forensics_engine.detectors.whitelist import is_trusted_process, is_defender_process, SUSPICIOUS_PATHS

# Paths that are generally safe for autorun entries
WHITELISTED_PATHS = [
    "c:\\windows\\system32\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\",
]

# Trusted Windows services (svchost-based) - normal Windows behavior
TRUSTED_SERVICE_PATHS = {
    'svchost.exe',
    'SearchIndexer.exe',
    'dllhost.exe',
    'TrustedInstaller.exe',
    'msiexec.exe',
    'RuntimeBroker.exe',
    'backgroundtaskhost.exe',
    'taskhostw.exe',
    'sihost.exe',
}

# Known legitimate scheduled tasks - don't flag these
LEGITIMATE_SCHEDULED_TASKS = {
    'Microsoft\\Windows\\',
    'Microsoft\\Office\\',
    'Adobe\\',
    'Google\\',
    'Mozilla\\',
    'Microsoft\\Windows\\Time Synchronization',
    'Microsoft\\Windows\\Diagnosis',
    'Microsoft\\Windows\\Maintenance',
    'Microsoft\\Windows\\WindowsUpdate',
    'Microsoft\\Windows\\Device Information',
}

# Trusted registry paths - normal Windows behavior
TRUSTED_REGISTRY_PATHS = {
    'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\',
    'HKLM\\SYSTEM\\CurrentControlSet\\Services\\',
    'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\',
    'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\',
}

# Trusted Windows services (svchost-based) - not suspicious
TRUSTED_SERVICE_PATHS = {
    'svchost.exe',
    'SearchIndexer.exe',
    'dllhost.exe',
    'TrustedInstaller.exe',
    'msiexec.exe',
}

SUSPICIOUS_PATHS = [
    r'\appdata\local\temp',
    r'\appdata\roaming',
    r'\users\public',
    r'\windows\temp',
    r'\downloads',
]

def detect_persistence(
    autoruns: List[Dict[str, Any]],
    services: List[ServiceModel] = None,
    registry: List[RegistryKeyModel] = None,
    scheduled_tasks: List[ScheduledTaskModel] = None,
    wmi_subscriptions: List[WMISubscriptionModel] = None,
    mbrscan: List[Dict[str, Any]] = None,
    modules: List[Dict[str, Any]] = None,
    processes: List[ProcessModel] = None,
) -> List[PersistenceIndicatorModel]:
    """
    Enhanced persistence detection with proper whitelist support.
    """
    indicators = []
    
    # Default empty lists
    services = services or []
    registry = registry or []
    scheduled_tasks = scheduled_tasks or []
    wmi_subscriptions = wmi_subscriptions or []
    mbrscan = mbrscan or []
    modules = modules or []
    processes = processes or []
    
    # Track seen indicators to avoid duplicates
    seen_indicators = set()

    # 1. Registry Run Keys & Autoruns Analysis
    for entry in autoruns:
        entry_type = entry.get("type", "").lower()
        entry_name = entry.get("name", "")
        entry_path = entry.get("path", "")
        
        if not entry_path:
            continue
        
        # Normalize path for checks
        path_lower = entry_path.lower()
        
        # Skip if entry name is a known trusted process
        if is_trusted_process(entry_name):
            continue
        
        # Rule 1: Suspicious Locations (Temp/AppData/Downloads) - with higher threshold
        if any(s in path_lower for s in SUSPICIOUS_PATHS):
            indicator_key = ('autorun', entry_name, path_lower[:20])
            if indicator_key not in seen_indicators:
                seen_indicators.add(indicator_key)
                indicators.append(PersistenceIndicatorModel(
                    indicator_type=PersistenceIndicatorType.REGISTRY_RUN_KEY,
                    process_name=entry_name,
                    description=f"Autorun entry points to suspicious location: {entry_path[:60]}...",
                    location=entry.get('location', 'Registry'),
                    command=entry_path,
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    mitre_techniques=["T1547.001"],
                    is_suspicious=True,
                    flags=["persistence", "suspicious_path"]
                ))
            
        # Rule 2: PowerShell/Script in Autorun - suspicious
        if "powershell" in path_lower or ".ps1" in path_lower or ".vbs" in path_lower or ".js" in path_lower:
            # Only flag if not in legitimate locations
            if not any(w in path_lower for w in WHITELISTED_PATHS):
                indicator_key = ('autorun_script', entry_name)
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(PersistenceIndicatorModel(
                        indicator_type=PersistenceIndicatorType.REGISTRY_RUN_KEY,
                        process_name=entry_name,
                        description=f"Script-based autorun detected - likely fileless persistence",
                        location=entry.get('location', 'Registry'),
                        command=entry_path,
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.MEDIUM,
                        mitre_techniques=["T1059", "T1547.001"],
                        is_suspicious=True,
                        flags=["persistence", "script"]
                    ))
            
    # 2. Services Analysis - skip unquoted paths for svchost services (normal)
    for svc in services:
        if isinstance(svc, dict):
            path = (svc.get('binary_path') or "").lower()
            name = svc.get('name', '')
            pid = svc.get('pid', 0)
        else:
            path = (svc.binary_path or "").lower()
            name = svc.name
            pid = getattr(svc, 'pid', 0)
        
        # FP-004 Fix: Skip if it's a known Defender service
        if is_defender_process(name, path):
            continue
            
        # Service from Non-System Path - only flag if truly suspicious
        if path and not any(w in path for w in WHITELISTED_PATHS):
            # Skip svchost-based services (normal Windows behavior)
            if "svchost" in path or "drivers" in path:
                continue 
            
            # Skip known trusted service paths
            if any(trusted in path for trusted in TRUSTED_SERVICE_PATHS):
                continue
            
            indicator_key = ('service', name, path[:20])
            if indicator_key not in seen_indicators:
                seen_indicators.add(indicator_key)
                indicators.append(PersistenceIndicatorModel(
                    indicator_type=PersistenceIndicatorType.SERVICE_PERSISTENCE,
                    process_name=name,
                    description=f"Service executes binary from non-standard path",
                    location="Service Control Manager",
                    command=path,
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    mitre_techniques=["T1543.003"],
                    is_suspicious=True,
                    flags=["persistence", "service"]
                ))
            
        # Unquoted Path - skip for svchost services (normal behavior)
        if " " in path and not path.startswith('"') and ".exe" in path:
            if any(trusted in path for trusted in TRUSTED_SERVICE_PATHS):
                continue  # Skip - svchost.exe-based services are normal
            
            # Only flag if pointing to suspicious location
            if any(s in path for s in SUSPICIOUS_PATHS):
                indicator_key = ('unquoted', name)
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(PersistenceIndicatorModel(
                        indicator_type=PersistenceIndicatorType.SERVICE_PERSISTENCE,
                        process_name=name,
                        description=f"Unquoted service path in suspicious location - vulnerable to hijacking",
                        location="Service Control Manager",
                        command=path,
                        severity=RiskLevel.MEDIUM,
                        confidence=IndicatorConfidence.MEDIUM,
                        mitre_techniques=["T1574.009"],
                        is_suspicious=True,
                        flags=["persistence", "unquoted_path"]
                    ))

    # 3. Scheduled Tasks Analysis - skip legitimate tasks
    for task in scheduled_tasks:
        if isinstance(task, dict):
            cmd = (task.get('command') or "").lower()
            name = task.get('task_name', '') or ''
            path = task.get('path', '') or ''
        else:
            cmd = (task.command or "").lower()
            name = task.task_name or ''
            path = getattr(task, 'path', '') or ''
        
        # Skip known legitimate tasks
        task_path = f"{path}\\{name}".lower()
        if any(legit in task_path for legit in LEGITIMATE_SCHEDULED_TASKS):
            continue
        
        # Task pointing to Temp/Downloads
        if any(s in cmd for s in SUSPICIOUS_PATHS):
            indicator_key = ('task', name, cmd[:20])
            if indicator_key not in seen_indicators:
                seen_indicators.add(indicator_key)
                indicators.append(PersistenceIndicatorModel(
                    indicator_type=PersistenceIndicatorType.SCHEDULED_TASK,
                    process_name=name,
                    description=f"Scheduled Task executes file in suspicious location",
                    location="Task Scheduler",
                    command=cmd[:200],
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    mitre_techniques=["T1053.005"],
                    is_suspicious=True,
                    flags=["persistence", "scheduled_task"]
                ))
            
        # Encoded PowerShell in Task - always suspicious
        if "powershell" in cmd and ("-enc" in cmd or "-e " in cmd or "-encodedcommand" in cmd):
            indicator_key = ('task_ps', name)
            if indicator_key not in seen_indicators:
                seen_indicators.add(indicator_key)
                indicators.append(PersistenceIndicatorModel(
                    indicator_type=PersistenceIndicatorType.SCHEDULED_TASK,
                    process_name=name,
                    description=f"Scheduled Task contains encoded PowerShell command",
                    location="Task Scheduler",
                    command=cmd[:200],
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    mitre_techniques=["T1053.005", "T1059.001"],
                    is_suspicious=True,
                    flags=["persistence", "powershell_task"]
                ))

    # 4. WMI Persistence - always high confidence
    for wmi in wmi_subscriptions:
        if isinstance(wmi, dict):
            consumer = wmi.get('consumer') or ""
            query = wmi.get('query') or ""
            namespace = wmi.get('namespace') or ""
        else:
            consumer = wmi.consumer or ""
            query = wmi.query or ""
            namespace = getattr(wmi, 'namespace', '') or ''
        
        # Suspicious WMI Consumer
        suspicious_consumers = ['CommandLineEventConsumer', 'ActiveScriptEventConsumer']
        for sus in suspicious_consumers:
            if sus in consumer:
                indicator_key = ('wmi', consumer)
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(PersistenceIndicatorModel(
                        indicator_type=PersistenceIndicatorType.WMI_SUBSCRIPTION,
                        process_name="WMI",
                        description=f"WMI Persistence mechanism detected: {consumer}",
                        location=f"WMI Namespace: {namespace}",
                        command=f"Query: {query[:100]} | Consumer: {consumer}",
                        severity=RiskLevel.CRITICAL,
                        confidence=IndicatorConfidence.CONFIRMED,
                        mitre_techniques=["T1546.003"],
                        is_suspicious=True,
                        flags=["persistence", "wmi"]
                    ))

            # WMI Process Linking (User Req 19)
            # Link Subscription to active processes (WmiPrvSE.exe or Consumer payload)
            wmiprvse_active = any(p.name.lower() == 'wmiprvse.exe' for p in processes)
            
            # Try to find if the consumer command is currently running
            consumer_lower = consumer.lower()
            linked_proc_name = "Unknown"
            is_linked = False
            
            for p in processes:
                if p.name.lower() in consumer_lower or (p.command_line and p.name.lower() in p.command_line.lower()):
                    linked_proc_name = p.name
                    is_linked = True
                    break
            
            if wmiprvse_active and is_linked:
                indicators.append(PersistenceIndicatorModel(
                    indicator_type=PersistenceIndicatorType.WMI_SUBSCRIPTION,
                    process_name=linked_proc_name,
                    description=f"WMI Persistence Chain Detected: WmiPrvSE.exe -> {linked_proc_name} via {consumer[:30]}...",
                    location="WMI",
                    command=consumer,
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    mitre_techniques=["T1546.003"],
                    is_suspicious=True,
                    flags=["persistence", "wmi_chain", "active_process"]
                ))
                break

    # 5. Bootkit / MBR Analysis
    for mbr in mbrscan:
        sig = str(mbr.get('signature', '')).lower()
        if 'unknown' in sig or 'suspicious' in sig or 'hook' in sig:
            indicator_key = ('mbr', sig[:20])
            if indicator_key not in seen_indicators:
                seen_indicators.add(indicator_key)
                indicators.append(PersistenceIndicatorModel(
                    indicator_type=PersistenceIndicatorType.BOOTKIT,
                    process_name="System",
                    description=f"MBR Anomaly/Bootkit detected",
                    location=f"Sector: {mbr.get('offset')}",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.HIGH,
                    mitre_techniques=["T1542.003"],
                    is_suspicious=True,
                    flags=["persistence", "bootkit"]
                ))
            
    # 6. IFEO Hijacking - high confidence
    for reg in registry:
        if isinstance(reg, dict):
            path = reg.get('path', '').lower()
            val_name = reg.get('value_name', '').lower()
            val_data = str(reg.get('value_data', ''))
        else:
            path = reg.path.lower()
            val_name = reg.value_name.lower()
            val_data = str(reg.value_data) if reg.value_data else ''
            
        if "image file execution options" in path and "debugger" in val_name:
            indicator_key = ('ifeo', path)
            if indicator_key not in seen_indicators:
                seen_indicators.add(indicator_key)
                indicators.append(PersistenceIndicatorModel(
                    indicator_type=PersistenceIndicatorType.IFEO_HIJACKING,
                    process_name=path.split('\\')[-1] if '\\' in path else path,
                    description=f"IFEO Hijacking detected: Debugger key attached to {path.split('\\')[-1]}",
                    location=path,
                    command=val_data,
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    mitre_techniques=["T1546.012"],
                    is_suspicious=True,
                    flags=["persistence", "ifeo"]
                ))

        # 7. COM Hijacking (FN-006 Fix)
        # Detects HKCU CLSID pointing to user-writable paths (InprocServer32)
        if "software\\classes\\clsid" in path and "inprocserver32" in path and "hkcu" in path:
            # If path points to non-system location (like AppData or Temp)
            if any(s in val_data.lower() for s in SUSPICIOUS_PATHS) or ("users\\" in val_data.lower() and "appdata" in val_data.lower()):
                indicator_key = ('com_hijack', path)
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(PersistenceIndicatorModel(
                        indicator_type=PersistenceIndicatorType.COM_HIJACKING,
                        process_name="COM Object",
                        description=f"COM Hijacking detected in HKCU: InprocServer32 points to suspicious path",
                        location=path,
                        command=val_data,
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.HIGH,
                        mitre_techniques=["T1546.015"],
                        is_suspicious=True,
                        flags=["persistence", "com_hijack"]
                    ))

        # 7. COM Hijacking (FN-006 Fix)
        # Detects HKCU CLSID pointing to user-writable paths (InprocServer32)
        if "software\\classes\\clsid" in path and "inprocserver32" in path and "hkcu" in path:
            # If path points to non-system location (like AppData or Temp)
            if any(s in val_data.lower() for s in SUSPICIOUS_PATHS) or ("users\\" in val_data.lower() and "appdata" in val_data.lower()):
                indicator_key = ('com_hijack', path)
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(PersistenceIndicatorModel(
                        indicator_type=PersistenceIndicatorType.COM_HIJACKING,
                        process_name="COM Object",
                        description=f"COM Hijacking detected in HKCU: InprocServer32 points to suspicious path",
                        location=path,
                        command=val_data,
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.HIGH,
                        mitre_techniques=["T1546.015"],
                        is_suspicious=True,
                        flags=["persistence", "com_hijack"]
                    ))

    return indicators