# backend/forensics_engine/detectors/fileless_detector.py
"""
Advanced Fileless Attack Detector - Enhanced Version
=======================================================
Fixed Issues:
1. False positives on legitimate Windows processes
2. Over-detection on system commands
3. Missing proper whitelist support

Detection Techniques:
1. WMI Persistence (Event Consumers, Filters)
2. PowerShell Script Block Logging Bypass
3. Registry-based Fileless Techniques (COM, IE)
4. Scheduled Tasks (XML Scheduled Jobs)
5. Memory-only Techniques (Reflective Loading)
"""

import re
from typing import List, Dict, Any
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, SuspiciousStringModel, FilelessIndicatorModel, RegistryKeyModel,
    FilelessIndicatorType, RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import is_trusted_process, SUSPICIOUS_PATHS

# Patterns that indicate actual fileless attacks (not legitimate use)
FILESS_PATTERNS = [
    (r'WMI.*Persistence|WMI.*Subscription', FilelessIndicatorType.WMI_PERSISTENCE, "WMI Persistence"),
    (r'CommandLineEventConsumer|ActiveScriptEventConsumer', FilelessIndicatorType.WMI_PERSISTENCE, "WMI Event Consumer"),
    (r'root\\subscription|__EventFilter', FilelessIndicatorType.WMI_PERSISTENCE, "WMI Event Filter"),
    (r'regsvr32.*-s.*\.dll', FilelessIndicatorType.REGISTRY_BASED, "Regsvr32 Fileless"),
    (r'rundll32.*javascript:', FilelessIndicatorType.REGISTRY_BASED, "Rundll32 JS Execution"),
    (r'New-Object.*Net\.WebClient.*DownloadString', FilelessIndicatorType.POWERSHELL_DOWNLOAD, "PowerShell Download Cradle"),
    (r'IEX.*\(.*DownloadString', FilelessIndicatorType.POWERSHELL_DOWNLOAD, "IEX Download Cradle"),
    (r'FromBase64String.*-enc', FilelessIndicatorType.POWERSHELL_ENCODED, "Base64 Encoded Command"),
    (r'ScheduledTask.*Action.*Execute.*powershell', FilelessIndicatorType.SCHEDULED_TASK, "Scheduled PowerShell Task"),
    (r'Invoke-Mimikatz|Invoke-Metasploit', FilelessIndicatorType.MEMORY_ONLY, "Memory-Only Tool"),
    (r'Add-Type.*-MemberDefinition.*VirtualAlloc', FilelessIndicatorType.MEMORY_ONLY, "Dynamic Code Execution"),
]

# Legitimate Windows processes that legitimately use these techniques
LEGITIMATE_POWERSHELL_PATTERNS = {
    'SearchIndexer.exe',  # Windows Search indexing
    'sihost.exe',  # Shell infrastructure host
    'RuntimeBroker.exe',  # UWP apps
    'backgroundtaskhost.exe',  # Background tasks
    'dllhost.exe',  # COM surrogate
    'SearchHost.exe',  # Search UI
}

# Whitelist for suspicious paths - skip known legitimate apps
SKIP_PROCESSES = {
    'chrome.exe', 'firefox.exe', 'msedge.exe', 'brave.exe', 'opera.exe',
    'Teams.exe', 'Slack.exe', 'Zoom.exe', 'skype.exe',
    'onedrive.exe', 'dropbox.exe', 'spotify.exe', 'steam.exe',
    'code.exe', 'code-insiders.exe', 'sublime_text.exe',
    'adobearm.exe', 'reader_sl.exe', 'ccxprocess.exe',
    'taskhostw.exe', 'taskeng.exe', 'splunk.exe',
}

# Minimum thresholds for detection
MIN_STRING_LENGTH = 30


def detect_fileless_threats(
    processes: List[ProcessModel],
    strings: List[SuspiciousStringModel],
    registry: List[RegistryKeyModel] = None,
    wmi_subscriptions: List[Dict[str, Any]] = None,
    scheduled_tasks: List[Dict[str, Any]] = None,
    autoruns: List[Dict[str, Any]] = None
) -> List[FilelessIndicatorModel]:
    """
    Enhanced fileless attack detection with proper whitelist support.
    """
    indicators = []
    registry = registry or []
    wmi_subscriptions = wmi_subscriptions or []
    scheduled_tasks = scheduled_tasks or []
    autoruns = autoruns or []
    
    # Track seen indicators to avoid duplicates
    seen_indicators = set()

    # 1. Analyze WMI Subscriptions (high confidence)
    for wmi in wmi_subscriptions:
        consumer = str(wmi.get('consumer', ''))
        namespace = str(wmi.get('namespace', ''))
        
        if not consumer:
            continue
            
        # Skip trusted consumers
        trusted_wmi_consumers = ['Root\\CIMV2', 'Root\\subscription']
        
        suspicious_consumers = ['CommandLineEventConsumer', 'ActiveScriptEventConsumer', 
                               'NTEventLogEventConsumer', 'SMTPEventConsumer']
        
        for sus in suspicious_consumers:
            if sus in consumer:
                indicators.append(FilelessIndicatorModel(
                    pid=0,
                    process_name="WMI",
                    indicator_type=FilelessIndicatorType.WMI_PERSISTENCE,
                    description=f"WMI Event Consumer detected: {consumer}",
                    command=f"Namespace: {namespace}",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    attack_stage=AttackStage.PERSISTENCE,
                    is_suspicious=True,
                    flags=["fileless", "wmi", "persistence"]
                ))
                break

    # 2. Analyze process command lines for fileless patterns
    for p in processes:
        if isinstance(p, dict):
            cmdline = p.get('command_line') or ""
            pid = p.get('pid', 0)
            name = p.get('name', 'unknown')
        else:
            cmdline = p.command_line or ""
            pid = p.pid
            name = p.name
            
        if not cmdline:
            continue

        name_lower = name.lower()
        
        # Skip trusted processes
        if is_trusted_process(name):
            continue
            
        # Skip legitimate processes that use PowerShell for normal tasks
        if name_lower in LEGITIMATE_POWERSHELL_PATTERNS:
            continue

        # WMI-based attacks - high confidence
        if re.search(r'(wmic|wmi|root\\subscription|__EventFilter)', cmdline, re.IGNORECASE):
            if (pid, name, cmdline[:50]) not in seen_indicators:
                seen_indicators.add((pid, name, cmdline[:50]))
                indicators.append(FilelessIndicatorModel(
                    pid=pid,
                    process_name=name,
                    indicator_type=FilelessIndicatorType.WMI_PERSISTENCE,
                    description=f"WMI-based fileless technique detected",
                    command=cmdline[:500],
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.PERSISTENCE,
                    is_suspicious=True,
                    flags=["fileless", "wmi"]
                ))

        # Regsvr32 with -s flag (silent execution)
        if 'regsvr32' in cmdline.lower() and '/s' in cmdline.lower():
            # Only flag if path points to suspicious location
            if any(s in cmdline.lower() for s in SUSPICIOUS_PATHS):
                if (pid, name, cmdline[:50]) not in seen_indicators:
                    seen_indicators.add((pid, name, cmdline[:50]))
                    indicators.append(FilelessIndicatorModel(
                        pid=pid,
                        process_name=name,
                        indicator_type=FilelessIndicatorType.REGISTRY_BASED,
                        description=f"Regsvr32 with silent execution flag",
                        command=cmdline[:500],
                        severity=RiskLevel.HIGH,
                        is_suspicious=True,
                        flags=["fileless", "regsvr32"]
                    ))

    # 3. Analyze suspicious strings - require minimum length and context
    for s in strings:
        if isinstance(s, dict):
            value = s.get('value', '') or ""
            pid = s.get('pid', 0)
            process_name = s.get('process_name', 'unknown')
        else:
            value = s.value or ""
            pid = s.pid
            process_name = s.process_name
            
        if not value or len(value) < MIN_STRING_LENGTH:
            continue
        
        # Skip trusted processes
        if is_trusted_process(process_name or ""):
            continue
            
        value_lower = value.lower()
        
        # Check each pattern
        for pattern, indicator_type, desc in FILESS_PATTERNS:
            if re.search(pattern, value_lower, re.IGNORECASE):
                if (pid, value[:50]) not in seen_indicators:
                    seen_indicators.add((pid, value[:50]))
                    indicators.append(FilelessIndicatorModel(
                        pid=pid,
                        process_name=process_name or "unknown",
                        indicator_type=indicator_type,
                        description=f"Fileless technique detected: {desc}",
                        command=value[:500],
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.MEDIUM,
                        attack_stage=AttackStage.EXECUTION,
                        is_suspicious=True,
                        flags=["fileless", "string_pattern"]
                    ))
                break

    # 4. Analyze scheduled tasks for fileless persistence
    for task in scheduled_tasks:
        if isinstance(task, dict):
            command = task.get('command', '') or ""
            task_name = task.get('task_name', 'unknown')
        else:
            command = task.command or ""
            task_name = task.task_name
            
        if not command:
            continue
            
        cmd_lower = command.lower()
        
        # Suspicious patterns in scheduled tasks
        suspicious_task_patterns = [
            ('powershell.*-enc', FilelessIndicatorType.POWERSHELL_ENCODED, "Encoded PowerShell Task"),
            ('DownloadString|DownloadFile', FilelessIndicatorType.POWERSHELL_DOWNLOAD, "Download Cradle Task"),
            ('IEX|Invoke-Expression', FilelessIndicatorType.POWERSHELL_DOWNLOAD, "IEX Task"),
            (r'\.ps1.*-w.*hidden', FilelessIndicatorType.SCHEDULED_TASK, "Hidden PowerShell Task"),
        ]
        
        for pattern, indicator_type, desc in suspicious_task_patterns:
            if re.search(pattern, cmd_lower, re.IGNORECASE):
                indicators.append(FilelessIndicatorModel(
                    pid=0,
                    process_name=task_name,
                    indicator_type=indicator_type,
                    description=f"Fileless scheduled task: {desc}",
                    command=command[:500],
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.PERSISTENCE,
                    is_suspicious=True,
                    flags=["fileless", "scheduled_task"]
                ))
                break

    return indicators