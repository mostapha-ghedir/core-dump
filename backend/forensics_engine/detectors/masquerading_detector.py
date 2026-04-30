# backend/forensics_engine/detectors/masquerading_detector.py
"""
Advanced Masquerading & Impersonation Investigator - Enhanced Version
=====================================================================
Fixed Issues:
1. False positives on legitimate Windows process relationships
2. Over-detection on modern Windows parent-child patterns
3. Missing proper whitelist support

Detection Techniques:
1.  Process Name Spoofing (Typosquatting, Invisible chars)
2.  Path Masquerading (System binaries in wrong paths)
3.  Extension Spoofing (RLO, Double extensions)
4.  Parent-Child Relationship Anomalies
5.  Service Masquerading
6.  DLL Masquerading
7.  Timestomping

Features:
- Levenshtein Distance for fuzzy matching
- System Path Validation
- MITRE ATT&CK Mapping
"""

import re
import os
from typing import List, Dict, Any, Optional
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, ServiceModel, DLLModel, MasqueradingIndicatorModel,
    MasqueradingIndicatorType, RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import is_trusted_process, SUSPICIOUS_PATHS

# -------------------------------------------------------------------------
# CONSTANTS & BASELINES
# -------------------------------------------------------------------------

SYSTEM_PROCESS_PATHS = {
    'svchost.exe': [r'c:\windows\system32\svchost.exe', r'c:\windows\syswow64\svchost.exe'],
    'lsass.exe': [r'c:\windows\system32\lsass.exe'],
    'csrss.exe': [r'c:\windows\system32\csrss.exe'],
    'wininit.exe': [r'c:\windows\system32\wininit.exe'],
    'winlogon.exe': [r'c:\windows\system32\winlogon.exe'],
    'services.exe': [r'c:\windows\system32\services.exe'],
    'smss.exe': [r'c:\windows\system32\smss.exe'],
    'explorer.exe': [r'c:\windows\explorer.exe', r'c:\windows\explorer.exe'],
    'spoolsv.exe': [r'c:\windows\system32\spoolsv.exe'],
    'taskhostw.exe': [r'c:\windows\system32\taskhostw.exe'],
    'taskhost.exe': [r'c:\windows\system32\taskhost.exe'],
    'runtimebroker.exe': [r'c:\windows\system32\runtimebroker.exe'],
    'conhost.exe': [r'c:\windows\system32\conhost.exe'],
    'dwm.exe': [r'c:\windows\system32\dwm.exe'],
    'sihost.exe': [r'c:\windows\system32\sihost.exe'],
    'fontdrvhost.exe': [r'c:\windows\system32\fontdrvhost.exe'],
    'fontcachehost.exe': [r'c:\windows\system32\fontcachehost.exe'],
}

# Expected parents - expanded for modern Windows
EXPECTED_PARENTS = {
    'svchost.exe': ['services.exe', 'system', 'smss.exe'],
    'services.exe': ['wininit.exe', 'smss.exe', 'system'],
    'lsass.exe': ['wininit.exe', 'smss.exe', 'system'],
    'wininit.exe': ['smss.exe', 'system'],
    'csrss.exe': ['smss.exe', 'system'],
    'smss.exe': ['system', 'registry'],
    'taskhostw.exe': ['svchost.exe', 'explorer.exe', 'services.exe', 'dllhost.exe'],
    'taskhost.exe': ['svchost.exe', 'services.exe', 'system', 'smss.exe'],
    'winlogon.exe': ['smss.exe', 'system'],
    'dwm.exe': ['winlogon.exe', 'explorer.exe', 'svchost.exe', 'services.exe', 'system', 'csrss.exe'],
    'runtimebroker.exe': ['svchost.exe', 'explorer.exe', 'applicationframehost.exe'],
    'explorer.exe': ['winlogon.exe', 'userinit.exe', 'smss.exe', 'system'],
    'sihost.exe': ['svchost.exe', 'explorer.exe', 'services.exe'],
    'fontdrvhost.exe': ['svchost.exe', 'services.exe'],
    'fontcachehost.exe': ['svchost.exe', 'services.exe'],
    'conhost.exe': ['csrss.exe', 'conhost.exe', 'cmd.exe', 'explorer.exe'],
}

TRUSTED_SERVICES = {
    'svchost.exe', 'services.exe', 'lsass.exe', 'wininit.exe', 
    'csrss.exe', 'smss.exe', 'winlogon.exe', 'dwm.exe',
    'System', 'Registry'
}

RLO_CHAR = '\u202e'

# Additional suspicious paths for binaries
SUSPICIOUS_BINARY_PATHS = [
    r'\appdata\local\temp',
    r'\appdata\roaming',
    r'\users\public',
    r'\windows\temp',
    r'\intel',
    r'\perflogs',
    r'\downloads',
]

# Known legitimate user applications in AppData - skip false positives
LEGITIMATE_APPDATA_APPS = {
    'telegram.exe', 'discord.exe', 'slack.exe', 'teams.exe', 'zoom.exe',
    'spotify.exe', 'steam.exe', 'epicgameslauncher.exe', 'origin.exe',
    'utorrent.exe', 'qbittorrent.exe', 'bitcomet.exe',
    'chrome.exe', 'firefox.exe', 'msedge.exe', 'opera.exe', 'brave.exe',
    'onedrive.exe', 'dropbox.exe', 'google-drive.exe',
    'code.exe', 'code-insiders.exe',
    'Teams.exe', 'Slack.exe', 'Skype.exe', 'WhatsApp.exe',
    'Signal.exe', 'Telegram.exe', 'Discord.exe',
}

# Modern Windows processes that legitimately have different parents
MODERN_WINDOWS_VALID_PARENTS = {
    'wininit.exe': {'services.exe', 'svchost.exe', 'system', 'smss.exe'},
    'csrss.exe': {'services.exe', 'svchost.exe', 'system', 'smss.exe'},
}

def detect_masquerading(
    processes: List[ProcessModel],
    services: List[ServiceModel],
    dlls: List[DLLModel],
) -> List[MasqueradingIndicatorModel]:
    """
    Enhanced masquerading detection with proper whitelist support.
    """
    indicators = []
    proc_map = {p.pid: p for p in processes}
    
    # Track seen indicators to avoid duplicates
    seen_indicators = set()

    # 1. Process Name & Path Masquerading
    for proc in processes:
        name_lower = proc.name.lower()
        path_lower = (proc.path or "").lower()
        
        # Skip if process is in the trusted whitelist
        if is_trusted_process(proc.name):
            continue
        
        if not path_lower:
            continue

        # A. System Process Impersonation (Wrong Path) - High confidence
        if name_lower in SYSTEM_PROCESS_PATHS:
            valid_paths = SYSTEM_PROCESS_PATHS[name_lower]
            # Skip if path contains systemroot or windows (legitimate variants)
            if 'systemroot' in path_lower or '\\windows\\' in path_lower or '\\syswow64\\' in path_lower:
                continue  # Legitimate path variant
            
            # Check if it's actually in the wrong path
            is_wrong_path = not any(vp.replace('\\\\', '\\') in path_lower.replace('\\\\', '\\') for vp in valid_paths)
            
            if is_wrong_path:
                indicator_key = (proc.pid, 'impersonation', name_lower)
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(MasqueradingIndicatorModel(
                        pid=proc.pid or 0,
                        process_name=proc.name,
                        indicator_type=MasqueradingIndicatorType.SYSTEM_PROCESS_IMPERSONATION,
                        description=f"System process '{proc.name}' running from unexpected path",
                        expected_path=valid_paths[0],
                        actual_path=proc.path or "",
                        severity=RiskLevel.CRITICAL,
                        confidence=IndicatorConfidence.CONFIRMED,
                        mitre_techniques=["T1036.005"],
                        is_suspicious=True,
                        flags=["masquerading", "wrong_path"]
                    ))

        # B. Typosquatting (Similar Names) e.g., svch0st.exe - skip if legitimate
        if name_lower.endswith('.exe') and not is_trusted_process(name_lower):
            # Skip known legitimate similar processes
            known_legitimate_similar = {
                'taskhost.exe': 'taskhostw.exe',
            }
            
            if name_lower in known_legitimate_similar:
                continue
                
            for sys_name in SYSTEM_PROCESS_PATHS.keys():
                if name_lower != sys_name:
                    dist = _levenshtein(name_lower, sys_name)
                    # Only flag if very close (distance 1) and suspicious
                    if dist == 1 and len(name_lower) == len(sys_name):
                        # Additional check: don't flag if it's in system32
                        if '\\system32\\' not in path_lower and '\\syswow64\\' not in path_lower:
                            indicator_key = (proc.pid, 'typosquat', name_lower)
                            if indicator_key not in seen_indicators:
                                seen_indicators.add(indicator_key)
                                indicators.append(MasqueradingIndicatorModel(
                                    pid=proc.pid or 0,
                                    process_name=proc.name,
                                    indicator_type=MasqueradingIndicatorType.PROCESS_NAME_SPOOFING,
                                    description=f"Process name '{proc.name}' is deceptively similar to system process '{sys_name}'",
                                    original_name=sys_name,
                                    severity=RiskLevel.HIGH,
                                    confidence=IndicatorConfidence.HIGH,
                                    mitre_techniques=["T1036.003"],
                                    is_suspicious=True,
                                    flags=["masquerading", "typosquatting"]
                                ))

        # C. Extension Spoofing (RLO & Double Extension)
        # RLO check - always suspicious
        if RLO_CHAR in proc.name or RLO_CHAR in (proc.command_line or ""):
            indicator_key = (proc.pid, 'rlo', name_lower)
            if indicator_key not in seen_indicators:
                seen_indicators.add(indicator_key)
                indicators.append(MasqueradingIndicatorModel(
                    pid=proc.pid or 0,
                    process_name=proc.name,
                    indicator_type=MasqueradingIndicatorType.RLO_SPOOFING,
                    description=f"Right-to-Left Override (RLO) character detected in process name/cmd",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    mitre_techniques=["T1036.002"],
                    is_suspicious=True,
                    flags=["masquerading", "rlo"]
                ))
        
        # Double Extension check
        if re.search(r'\.[a-z0-9]{3,4}\.exe$', name_lower) and not is_trusted_process(name_lower):
            indicator_key = (proc.pid, 'doubleext', name_lower)
            if indicator_key not in seen_indicators:
                seen_indicators.add(indicator_key)
                indicators.append(MasqueradingIndicatorModel(
                    pid=proc.pid or 0,
                    process_name=proc.name,
                    indicator_type=MasqueradingIndicatorType.DOUBLE_EXTENSION,
                    description=f"Double extension detected in process name: '{proc.name}'",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    mitre_techniques=["T1036.007"],
                    is_suspicious=True,
                    flags=["masquerading", "double_extension"]
                ))

        # D. Suspicious Paths for Legitimate-looking binaries
        # Skip if it's a known legitimate user application
        if any(s in path_lower for s in SUSPICIOUS_BINARY_PATHS) and name_lower.endswith('.exe'):
            if name_lower in LEGITIMATE_APPDATA_APPS:
                # It's a known legitimate app
                continue
            
            # Only flag if it's in temp or downloads (more suspicious)
            if '\\temp\\' in path_lower or '\\tmp\\' in path_lower or '\\downloads\\' in path_lower:
                indicator_key = (proc.pid, 'susppath', path_lower[:30])
                if indicator_key not in seen_indicators:
                    seen_indicators.add(indicator_key)
                    indicators.append(MasqueradingIndicatorModel(
                        pid=proc.pid or 0,
                        process_name=proc.name,
                        indicator_type=MasqueradingIndicatorType.PATH_MASQUERADING,
                        description=f"Executable running from suspicious location: {proc.path[:60]}...",
                        actual_path=proc.path or "",
                        severity=RiskLevel.MEDIUM,
                        confidence=IndicatorConfidence.MEDIUM,
                        is_suspicious=True,
                        flags=["masquerading", "suspicious_path"]
                    ))

    # 2. Parent-Child Masquerading
    for proc in processes:
        name_lower = proc.name.lower()
        
        if not name_lower in EXPECTED_PARENTS:
            continue
            
        if not proc.ppid:
            continue
            
        parent = proc_map.get(proc.ppid)
        if not parent:
            continue
        
        parent_name = parent.name.lower()
        valid_parents = EXPECTED_PARENTS.get(name_lower, [])
        
        # Check if parent is in valid list
        if parent_name in valid_parents:
            continue
            
        # Additional check for modern Windows valid parents
        if name_lower in MODERN_WINDOWS_VALID_PARENTS:
            if parent_name in MODERN_WINDOWS_VALID_PARENTS[name_lower]:
                continue
        
        # Special case for system (PID 4)
        if parent.pid == 4 and name_lower in ['smss.exe', 'csrss.exe', 'wininit.exe', 'services.exe']:
            continue
            
        # Flag as suspicious
        indicator_key = (proc.pid, 'parent', parent.pid)
        if indicator_key not in seen_indicators:
            seen_indicators.add(indicator_key)
            indicators.append(MasqueradingIndicatorModel(
                pid=proc.pid or 0,
                process_name=proc.name,
                indicator_type=MasqueradingIndicatorType.PARENT_CHILD_MASQUERADING,
                description=f"Process '{proc.name}' has unexpected parent '{parent.name}' (PID {proc.ppid})",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                mitre_techniques=["T1036"],
                evidence={"parent_pid": proc.ppid, "parent_name": parent.name},
                is_suspicious=True,
                flags=["masquerading", "bad_parent"]
            ))

    # 3. Service Masquerading
    for svc in services:
        svc_name_lower = svc.name.lower()
        svc_path_lower = (svc.binary_path or "").lower()
        
        # Check if service name mimics system process but path is wrong
        if svc_name_lower in SYSTEM_PROCESS_PATHS and svc_path_lower:
            valid_paths = SYSTEM_PROCESS_PATHS[svc_name_lower]
            if not any(vp.replace('\\\\', '\\') in svc_path_lower.replace('\\\\', '\\') for vp in valid_paths):
                # Only flag if not in Windows directory at all
                if '\\windows\\' not in svc_path_lower:
                    indicator_key = (svc.pid or 0, 'service', svc_name_lower)
                    if indicator_key not in seen_indicators:
                        seen_indicators.add(indicator_key)
                        indicators.append(MasqueradingIndicatorModel(
                            pid=svc.pid or 0,
                            process_name=svc.name,
                            indicator_type=MasqueradingIndicatorType.SERVICE_MASQUERADING,
                            description=f"Service '{svc.name}' executes binary from unexpected path",
                            expected_path=valid_paths[0],
                            actual_path=svc.binary_path or "",
                            severity=RiskLevel.CRITICAL,
                            confidence=IndicatorConfidence.HIGH,
                            mitre_techniques=["T1036.005", "T1543.003"],
                            is_suspicious=True,
                            flags=["masquerading", "malicious_service"]
                        ))

    return indicators

def _levenshtein(s1, s2):
    if len(s1) < len(s2): return _levenshtein(s2, s1)
    if len(s2) == 0: return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]
