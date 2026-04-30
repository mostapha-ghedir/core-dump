# backend/forensics_engine/detectors/privilege_escalation_detector.py
"""
Advanced Privilege Escalation Detector - Professional Version
=============================================================
Comprehensive detection for all privilege escalation attack patterns.

Detection Techniques:
1. UAC Bypass (Registry hijacking, COM object abuse, fodhelper, eventvwr, etc.)
2. Token Manipulation & Impersonation (SeImpersonatePrivilege, SeDebugPrivilege)
3. Named Pipe Impersonation (Potato attacks: RottenPotato, JuicyPotato, PrintSpoofer)
4. Unquoted Service Paths
5. Vulnerable Service Detection (DLL Hijacking via services)
6. Access Token Abuse (CreateProcessWithTokenW, DuplicateTokenEx)
7. Process Injection for privilege inheritance
8. Kernel Exploits Indicators (driver loading, vulnerable drivers)
9. Scheduled Task Abuse for SYSTEM execution
10. LSASS Access (credential-based escalation entry point)
11. YARA + String-based escalation framework detection
"""

import re
import math
from typing import List, Dict, Any, Set, Optional, Tuple
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, RegistryKeyModel, SuspiciousStringModel,
    EntropyRegionModel, ThreadInfoModel, ServiceModel, ScheduledTaskModel,
    HandleModel, DLLModel,
    PrivilegeEscalationIndicatorModel, PrivilegeEscalationIndicatorType,
    RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    TRUSTED_SYSTEM_PROCESSES
)


# ============================================================================
# UAC BYPASS SIGNATURES
# ============================================================================

# Registry keys abused for UAC bypass via COM object hijacking
UAC_BYPASS_REGISTRY_KEYS = [
    r'Software\\Classes\\mscfile\\shell\\open\\command',
    r'Software\\Classes\\ms-settings\\shell\\open\\command',
    r'Software\\Classes\\exefile\\shell\\open\\command',
    r'Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\control.exe',
    r'Software\\Classes\\CLSID\\{.*}\\InprocServer32',  # COM hijack
    r'Software\\Classes\\CLSID\\{.*}\\LocalServer32',
    r'Environment\\UserInitMprLogonScript',  # UserInitMprLogonScript abuse
]

# Known UAC bypass techniques via command line
UAC_BYPASS_CMD_PATTERNS = [
    (r'fodhelper\.exe', PrivilegeEscalationIndicatorType.UAC_BYPASS, "FodHelper UAC Bypass"),
    (r'eventvwr\.exe.*\/v:', PrivilegeEscalationIndicatorType.UAC_BYPASS, "Eventvwr UAC Bypass"),
    (r'sdclt\.exe.*\/kickoffelev', PrivilegeEscalationIndicatorType.UAC_BYPASS, "SDClt UAC Bypass"),
    (r'computerdefaults\.exe', PrivilegeEscalationIndicatorType.UAC_BYPASS, "ComputerDefaults UAC Bypass"),
    (r'diskcleanup\.exe', PrivilegeEscalationIndicatorType.UAC_BYPASS, "DiskCleanup UAC Bypass"),
    (r'cmstp\.exe.*\/s.*\/ns', PrivilegeEscalationIndicatorType.UAC_BYPASS, "CMSTP UAC Bypass"),
    (r'bypassuac', PrivilegeEscalationIndicatorType.UAC_BYPASS, "UAC Bypass tool signature"),
    (r'uacme', PrivilegeEscalationIndicatorType.UAC_BYPASS, "UACMe framework detected"),
]

# ============================================================================
# TOKEN MANIPULATION SIGNATURES
# ============================================================================

TOKEN_MANIPULATION_PATTERNS = [
    (r'whoami\s+/priv', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "Privilege enumeration via whoami"),
    (r'seimpersonateprivilege', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "SeImpersonatePrivilege check"),
    (r'sedebugprivilege', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "SeDebugPrivilege check"),
    (r'setakeownershipprivilege', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "SeTakeOwnershipPrivilege check"),
    (r'adjusttokenprivileges', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "AdjustTokenPrivileges API call"),
    (r'createprocesswithtokenw', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "CreateProcessWithTokenW - token abuse"),
    (r'duplicatetokenex', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "DuplicateTokenEx - token cloning"),
    (r'impersonateloggedonuser', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "ImpersonateLoggedOnUser call"),
    (r'logonuserw?.*logon32', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "LogonUser with privilege escalation"),
]

# Processes that legitimately use token operations (whitelist)
TOKEN_OPERATION_WHITELIST = {
    'lsass.exe', 'winlogon.exe', 'services.exe', 'svchost.exe', 'csrss.exe',
    'wininit.exe', 'smss.exe', 'spoolsv.exe', 'SearchIndexer.exe',
    'taskhostw.exe', 'userinit.exe', 'LogonUI.exe', 'wlms.exe'
}

# ============================================================================
# POTATO / NAMED PIPE IMPERSONATION (Privilege Escalation via impersonation)
# ============================================================================

POTATO_ATTACK_PATTERNS = [
    (r'printspoofer', PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION, "PrintSpoofer - Named Pipe Impersonation"),
    (r'juicypotato', PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION, "JuicyPotato CLSID abuse"),
    (r'rottenpotato', PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION, "RottenPotato NTLM relay"),
    (r'sweetpotato', PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION, "SweetPotato privilege escalation"),
    (r'godpotato', PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION, "GodPotato SYSTEM impersonation"),
    (r'roguepotato', PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION, "RoguePotato fake OXID resolver"),
    (r'\\\\\.\\pipe\\.*spoolss', PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION, "Spoolss named pipe abuse"),
    (r'connectpipe|createdpipe|impersonatenamedpipeClient', PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION, "Named pipe impersonation API"),
]

# ============================================================================
# UNQUOTED SERVICE PATH
# ============================================================================

UNQUOTED_SERVICE_PATH_REGEX = re.compile(
    r'^[^"\']\S+\s\S+',  # Path has spaces but is not quoted
    re.IGNORECASE
)

SYSTEM_SERVICE_PATH_PREFIXES = [
    r'c:\\windows\\', r'c:\\program files\\windows', r'c:\\windows\\system32\\'
]

# ============================================================================
# KERNEL / DRIVER EXPLOITATION INDICATORS
# ============================================================================

VULNERABLE_DRIVER_NAMES = {
    # BYOVD (Bring Your Own Vulnerable Driver) known exploited drivers
    'dbutil_2_3.sys', 'rtcore64.sys', 'gdrv.sys', 'aswarpot.sys',
    'iqvw64e.sys', 'asmmap64.sys', 'cpuz141.sys', 'nvflash.sys',
    'elbycdio.sys', 'physmem.sys', 'opticaldrive.sys', 'amifldrv64.sys',
    'winio64.sys', 'inpoutx64.sys', 'tvicport.sys', 'echodrv.sys',
    'mhyprot2.sys',  # Genshin Impact driver abuse (seen in ransomware)
}

DRIVER_LOAD_PATTERNS = [
    (r'sc\s+create.*type=\s*kernel', PrivilegeEscalationIndicatorType.KERNEL_EXPLOIT, "Kernel driver service creation"),
    (r'ntloaddriver', PrivilegeEscalationIndicatorType.KERNEL_EXPLOIT, "NtLoadDriver direct syscall"),
    (r'loaddriver|ZwLoadDriver', PrivilegeEscalationIndicatorType.KERNEL_EXPLOIT, "Driver load API abuse"),
    (r'seloaddriverprivilege', PrivilegeEscalationIndicatorType.KERNEL_EXPLOIT, "SeLoadDriverPrivilege check"),
]

# ============================================================================
# EXPLOITATION FRAMEWORK STRINGS (LOLBAS / Tools)
# ============================================================================

PRIVESC_TOOL_SIGNATURES = {
    "BeEF": [r'beef', r'browser.*exploit.*framework'],
    "PowerSploit": [r'powersploit', r'invoke-allchecks', r'get-system', r'invoke-serviceabuse'],
    "PrivescCheck": [r'privesccheck', r'invoke-privesccheck'],
    "SharpUp": [r'sharpup'],
    "WinPEAS": [r'winpeas', r'peass'],
    "PEASS-ng": [r'peass-ng', r'linpeas'],
    "Seatbelt": [r'seatbelt'],
    "Watson": [r'watson.*exploit', r'exploitinfo'],
    "BeRoot": [r'beroot'],
}

# ============================================================================
# LSASS ACCESS PATTERNS (Credential + Privilege entry points)
# ============================================================================

LSASS_ACCESS_PATTERNS = [
    (r'sekurlsa', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "Mimikatz sekurlsa - LSASS access"),
    (r'lsass.*minidump|minidump.*lsass', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "LSASS memory dump"),
    (r'comsvcs.*minidump.*lsass', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "comsvcs.dll LSASS dump"),
    (r'procdump.*lsass|lsass.*procdump', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "ProcDump LSASS access"),
    (r'tasklist.*lsass|taskkill.*lsass', PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION, "LSASS process enumeration"),
]

# ============================================================================
# SCHEDULED TASK PRIVESC (Running tasks as SYSTEM)
# ============================================================================

TASK_PRIVESC_PATTERNS = [
    r'schtasks.*\/ru\s+system',
    r'schtasks.*\/create.*\/rl\s+highest',
    r'at\.exe\s+\d+:\d+',  # Legacy at.exe scheduler
    r'powershell.*register-scheduledtask.*runlevel.*highest',
]

# ============================================================================
# SCORING ENGINE
# ============================================================================

def _score_process_for_privesc(
    name: str,
    cmd: str,
    pid: int,
    dlls: List[DLLModel],
    threads: List[ThreadInfoModel]
) -> Tuple[int, List[str]]:
    """
    Score-based evaluation for privilege escalation likelihood.
    Returns (score, reasons).
    """
    score = 0
    reasons = []
    name_lower = name.lower()

    # --- Command-line UAC bypass patterns ---
    for pattern, _, desc in UAC_BYPASS_CMD_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            score += 5
            reasons.append(f"UAC bypass pattern: {desc}")
            break

    # --- Token manipulation patterns ---
    for pattern, _, desc in TOKEN_MANIPULATION_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            if name_lower not in TOKEN_OPERATION_WHITELIST:
                score += 4
                reasons.append(f"Token operation: {desc}")
            break

    # --- Potato / Named Pipe patterns ---
    for pattern, _, desc in POTATO_ATTACK_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            score += 6
            reasons.append(f"Potato attack: {desc}")
            break

    # --- LSASS access patterns ---
    for pattern, _, desc in LSASS_ACCESS_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            score += 5
            reasons.append(f"LSASS access: {desc}")
            break

    # --- Driver loading patterns ---
    for pattern, _, desc in DRIVER_LOAD_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            score += 5
            reasons.append(f"Kernel driver: {desc}")
            break

    # --- Scheduled task privesc ---
    for pattern in TASK_PRIVESC_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            score += 4
            reasons.append("Scheduled task SYSTEM execution")
            break

    # --- Suspicious process context (non-system running system tools) ---
    if name_lower in ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe']:
        if score > 0:
            score += 2
            reasons.append(f"Scripting engine ({name}) involved in privesc")

    return score, reasons


def _calculate_entropy(data: str) -> float:
    """Shannon entropy calculation."""
    if not data:
        return 0.0
    entropy = 0.0
    for x in range(256):
        p_x = data.count(chr(x)) / len(data)
        if p_x > 0:
            entropy -= p_x * math.log2(p_x)
    return entropy


# ============================================================================
# SUB-DETECTION FUNCTIONS
# ============================================================================

def _detect_uac_bypass_registry(
    registry: List[RegistryKeyModel]
) -> List[PrivilegeEscalationIndicatorModel]:
    """Detect UAC bypass via registry COM/file handler hijacking."""
    indicators = []

    for reg in registry:
        path = reg.get('path', '') if isinstance(reg, dict) else reg.path
        val = str(reg.get('value_data', '') if isinstance(reg, dict) else reg.value_data)

        for uac_key in UAC_BYPASS_REGISTRY_KEYS:
            if re.search(uac_key, path, re.IGNORECASE) and val and val.strip():
                # Filter out legitimate system paths
                is_system_path = any(
                    re.search(p, val, re.IGNORECASE)
                    for p in SYSTEM_SERVICE_PATH_PREFIXES
                )
                if not is_system_path:
                    indicators.append(PrivilegeEscalationIndicatorModel(
                        pid=0,
                        process_name="Registry",
                        indicator_type=PrivilegeEscalationIndicatorType.UAC_BYPASS,
                        description=f"UAC Bypass via Registry COM hijack: {path} → {val[:100]}",
                        severity=RiskLevel.CRITICAL,
                        confidence=IndicatorConfidence.HIGH,
                        attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                        mitre_tactics=["Privilege Escalation", "Defense Evasion"],
                        mitre_techniques=["T1548.002"],
                        is_suspicious=True,
                        flags=["privesc", "uac_bypass", "registry_hijack"]
                    ))

    return indicators


def _detect_unquoted_service_paths(
    services: List[ServiceModel]
) -> List[PrivilegeEscalationIndicatorModel]:
    """Detect services with unquoted paths containing spaces (DLL/EXE injection vector)."""
    indicators = []

    for svc in services:
        if isinstance(svc, dict):
            bin_path = svc.get('binary_path', '') or svc.get('image_path', '')
            svc_name = svc.get('name', 'unknown')
            start_type = svc.get('start_type', '')
        else:
            bin_path = getattr(svc, 'binary_path', '') or getattr(svc, 'image_path', '')
            svc_name = getattr(svc, 'name', 'unknown')
            start_type = getattr(svc, 'start_type', '')

        if not bin_path:
            continue

        # Skip already quoted or system paths
        if bin_path.startswith('"') or bin_path.startswith("'"):
            continue

        is_system = any(
            re.match(p, bin_path, re.IGNORECASE) for p in SYSTEM_SERVICE_PATH_PREFIXES
        )
        if is_system:
            continue

        # Detect: path has spaces and is not quoted
        if UNQUOTED_SERVICE_PATH_REGEX.match(bin_path):
            indicators.append(PrivilegeEscalationIndicatorModel(
                pid=0,
                process_name=svc_name,
                indicator_type=PrivilegeEscalationIndicatorType.UNQUOTED_SERVICE_PATH,
                description=f"Unquoted service path: {bin_path[:150]}",
                severity=RiskLevel.MEDIUM,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                mitre_tactics=["Privilege Escalation"],
                mitre_techniques=["T1574.009"],
                is_suspicious=True,
                flags=["privesc", "unquoted_path", "service_abuse"]
            ))

    return indicators


def _detect_vulnerable_drivers(
    processes: List[ProcessModel],
    dlls: List[DLLModel]
) -> List[PrivilegeEscalationIndicatorModel]:
    """Detect BYOVD (Bring Your Own Vulnerable Driver) attacks."""
    indicators = []

    for dll in dlls:
        dll_name = (dll.get('name', '') if isinstance(dll, dict) else getattr(dll, 'name', '')).lower()
        dll_path = (dll.get('path', '') if isinstance(dll, dict) else getattr(dll, 'path', '')).lower()
        pid = dll.get('pid', 0) if isinstance(dll, dict) else getattr(dll, 'pid', 0)
        proc_name = dll.get('process_name', 'unknown') if isinstance(dll, dict) else getattr(dll, 'process_name', 'unknown')

        for vd in VULNERABLE_DRIVER_NAMES:
            if vd in dll_name or vd in dll_path:
                indicators.append(PrivilegeEscalationIndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=PrivilegeEscalationIndicatorType.KERNEL_EXPLOIT,
                    description=f"BYOVD Attack: Known vulnerable driver loaded: {vd}",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                    mitre_tactics=["Privilege Escalation"],
                    mitre_techniques=["T1068"],
                    is_suspicious=True,
                    flags=["privesc", "byovd", "kernel_exploit", vd.replace('.', '_')]
                ))

    return indicators


def _detect_privesc_tools_strings(
    strings: List[SuspiciousStringModel],
    processes: List[ProcessModel]
) -> List[PrivilegeEscalationIndicatorModel]:
    """Detect known privilege escalation tool signatures in strings."""
    indicators = []

    all_strings = []
    for s in strings:
        val = s.get('value', '') if isinstance(s, dict) else getattr(s, 'value', '')
        pid = s.get('pid', 0) if isinstance(s, dict) else getattr(s, 'pid', 0)
        proc = s.get('process_name', 'unknown') if isinstance(s, dict) else getattr(s, 'process_name', 'unknown')
        all_strings.append((val.lower(), pid, proc))

    for tool_name, patterns in PRIVESC_TOOL_SIGNATURES.items():
        matched_strings = []
        match_pid, match_proc = 0, 'unknown'

        for val, pid, proc in all_strings:
            for pat in patterns:
                if re.search(pat, val, re.IGNORECASE):
                    matched_strings.append(val[:80])
                    match_pid, match_proc = pid, proc
                    break

        if matched_strings:
            indicators.append(PrivilegeEscalationIndicatorModel(
                pid=match_pid,
                process_name=match_proc,
                indicator_type=PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION,
                description=f"Privilege escalation tool detected: {tool_name} | Matched: {matched_strings[0]}",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                mitre_tactics=["Privilege Escalation", "Discovery"],
                mitre_techniques=["T1078", "T1134"],
                is_suspicious=True,
                flags=["privesc", "tool_detected", tool_name.lower().replace(" ", "_")]
            ))

    return indicators


def _detect_command_line_privesc(
    processes: List[ProcessModel],
    dlls: List[DLLModel],
    threads: List[ThreadInfoModel]
) -> List[PrivilegeEscalationIndicatorModel]:
    """Score-based command line analysis for privilege escalation."""
    indicators = []

    for proc in processes:
        if isinstance(proc, dict):
            pid = proc.get('pid', 0)
            name = proc.get('name', 'unknown')
            cmd = proc.get('command_line') or ""
            ppid = proc.get('ppid', 0)
        else:
            pid = proc.pid
            name = proc.name
            cmd = proc.command_line or ""
            ppid = getattr(proc, 'ppid', 0)

        if not cmd:
            continue

        if is_trusted_process(name):
            continue

        # Score-based detection
        score, reasons = _score_process_for_privesc(name, cmd, pid, dlls, threads)

        if score >= 4:
            severity = RiskLevel.CRITICAL if score >= 8 else RiskLevel.HIGH if score >= 5 else RiskLevel.MEDIUM
            confidence = IndicatorConfidence.CONFIRMED if score >= 8 else IndicatorConfidence.HIGH if score >= 5 else IndicatorConfidence.MEDIUM

            # Determine the dominant indicator type
            ind_type = PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION
            for r in reasons:
                if "uac" in r.lower():
                    ind_type = PrivilegeEscalationIndicatorType.UAC_BYPASS
                    break
                elif "potato" in r.lower() or "named pipe" in r.lower():
                    ind_type = PrivilegeEscalationIndicatorType.NAMED_PIPE_IMPERSONATION
                    break
                elif "kernel" in r.lower() or "driver" in r.lower():
                    ind_type = PrivilegeEscalationIndicatorType.KERNEL_EXPLOIT
                    break

            indicators.append(PrivilegeEscalationIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=ind_type,
                description=f"Privilege escalation indicators (score={score}): {' | '.join(reasons)}",
                command=cmd[:250],
                severity=severity,
                confidence=confidence,
                attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                mitre_tactics=["Privilege Escalation"],
                mitre_techniques=["T1548", "T1134", "T1068"],
                is_suspicious=True,
                flags=["privesc"] + [r.split(':')[0].lower().replace(' ', '_') for r in reasons[:3]]
            ))

    return indicators


def _detect_scheduled_task_privesc(
    processes: List[ProcessModel],
    scheduled_tasks: List[ScheduledTaskModel]
) -> List[PrivilegeEscalationIndicatorModel]:
    """Detect scheduled tasks configured to run as SYSTEM or with elevated privileges."""
    indicators = []

    for task in scheduled_tasks:
        if isinstance(task, dict):
            run_as = task.get('run_as', '') or task.get('user', '')
            task_name = task.get('name', 'unknown')
            action = task.get('action', '') or task.get('command', '')
        else:
            run_as = getattr(task, 'run_as', '') or getattr(task, 'user', '')
            task_name = getattr(task, 'name', 'unknown')
            action = getattr(task, 'action', '') or getattr(task, 'command', '')

        if not run_as or not action:
            continue

        if re.search(r'\bsystem\b', run_as, re.IGNORECASE):
            # Check if the action is not a legitimate Windows binary
            is_system_binary = re.search(
                r'c:\\windows\\(system32|syswow64)\\[a-zA-Z0-9_\.]+\.exe',
                action, re.IGNORECASE
            )

            for pattern in TASK_PRIVESC_PATTERNS:
                # Check process command lines for task creation
                pass  # Handled in command-line detection

            if not is_system_binary:
                indicators.append(PrivilegeEscalationIndicatorModel(
                    pid=0,
                    process_name=task_name,
                    indicator_type=PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION,
                    description=f"Scheduled task '{task_name}' runs as SYSTEM: {action[:150]}",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                    mitre_tactics=["Privilege Escalation", "Persistence"],
                    mitre_techniques=["T1053.005"],
                    is_suspicious=True,
                    flags=["privesc", "scheduled_task", "system_execution"]
                ))

    return indicators


def _detect_yarascan_privesc(
    yarascan_results: List[dict]
) -> List[PrivilegeEscalationIndicatorModel]:
    """Detect privilege escalation frameworks via YARA matches."""
    indicators = []

    YARA_PRIVESC_PATTERNS = {
        "Mimikatz": [r'mimikatz', r'sekurlsa', r'kerberos.*golden'],
        "PowerSploit": [r'powersploit', r'invoke-allchecks'],
        "BeRoot": [r'beroot'],
        "SharpUp": [r'sharpup'],
        "WinPEAS": [r'winpeas'],
        "Seatbelt": [r'seatbelt'],
        "Generic PrivEsc": [r'PrivEsc_', r'UAC_Bypass', r'Token_Theft', r'Elevate_'],
    }

    for yara in yarascan_results:
        rule_name = yara.get('rule', '').lower()
        pid = yara.get('pid', 0)
        proc_name = yara.get('process_name', 'unknown')

        for tool, patterns in YARA_PRIVESC_PATTERNS.items():
            if any(re.search(p, rule_name) for p in patterns):
                indicators.append(PrivilegeEscalationIndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION,
                    description=f"YARA detected privilege escalation tool: {tool} (rule: {rule_name})",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                    mitre_tactics=["Privilege Escalation"],
                    mitre_techniques=["T1134", "T1548"],
                    is_suspicious=True,
                    flags=["privesc", "yara", tool.lower()]
                ))
                break

    return indicators


def _detect_dangerous_privileges(
    privileges: List[Dict[str, Any]]
) -> List[PrivilegeEscalationIndicatorModel]:
    """Detect dangerous process privileges enabled."""
    indicators = []
    
    DANGEROUS_PRIVS = {
        'SeDebugPrivilege': ("Process can debug other processes - potential credential theft", RiskLevel.HIGH),
        'SeLoadDriverPrivilege': ("Process can load kernel drivers - potential rootkit installation", RiskLevel.CRITICAL),
        'SeBackupPrivilege': ("Process can read any file - potential data theft", RiskLevel.HIGH),
        'SeTcbPrivilege': ("Process has SYSTEM-level privileges", RiskLevel.CRITICAL),
        'SeTakeOwnershipPrivilege': ("Process can take ownership of objects", RiskLevel.HIGH)
    }
    
    for priv in privileges:
        name = priv.get('privilege', '')
        state = priv.get('state', '').lower()
        pid = priv.get('pid', 0)
        proc_name = priv.get('process', 'unknown')
        
        if 'enabled' in state and name in DANGEROUS_PRIVS:
            desc, severity = DANGEROUS_PRIVS[name]
            
            # Filter noise from core system processes where this is expected
            if name in ['SeDebugPrivilege', 'SeTcbPrivilege'] and is_trusted_process(proc_name):
                if proc_name.lower() in ['lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'svchost.exe']:
                    continue
            
            indicators.append(PrivilegeEscalationIndicatorModel(
                pid=pid,
                process_name=proc_name,
                indicator_type=PrivilegeEscalationIndicatorType.TOKEN_MANIPULATION,
                description=f"{name} Enabled: {desc}",
                severity=severity,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                mitre_techniques=["T1134"],
                is_suspicious=True,
                flags=["privesc", "dangerous_privilege", name]
            ))
            
    return indicators


# ============================================================================
# MAIN DETECTION FUNCTION
# ============================================================================

def detect_privilege_escalation(
    processes: List[ProcessModel],
    registry: List[RegistryKeyModel],
    strings: List[SuspiciousStringModel] = None,
    services: List[ServiceModel] = None,
    scheduled_tasks: List[ScheduledTaskModel] = None,
    dlls: List[DLLModel] = None,
    threads: List[ThreadInfoModel] = None,
    handles: List[dict] = None,
    yarascan_results: List[dict] = None,
    privileges: List[Dict[str, Any]] = None,
) -> List[PrivilegeEscalationIndicatorModel]:
    """
    Comprehensive Privilege Escalation Detection
    ============================================
    Detects all types of privilege escalation:
    - UAC bypass techniques
    - Token manipulation and impersonation
    - Named pipe / Potato attacks
    - Unquoted service path exploitation
    - Vulnerable kernel driver loading (BYOVD)
    - Scheduled task SYSTEM execution
    - Tool signatures (Mimikatz, PowerSploit, WinPEAS, etc.)
    - YARA rule matches
    """
    indicators = []

    # Normalize inputs
    strings = strings or []
    services = services or []
    scheduled_tasks = scheduled_tasks or []
    dlls = dlls or []
    threads = threads or []
    handles = handles or []
    yarascan_results = yarascan_results or []
    privileges = privileges or []

    # 1. UAC Bypass via Registry
    indicators.extend(_detect_uac_bypass_registry(registry))

    # 2. Command-line based detection (scored multi-pattern)
    indicators.extend(_detect_command_line_privesc(processes, dlls, threads))

    # 3. Unquoted service paths
    indicators.extend(_detect_unquoted_service_paths(services))

    # 4. Vulnerable / BYOVD drivers
    indicators.extend(_detect_vulnerable_drivers(processes, dlls))

    # 5. Tool signatures in memory strings
    indicators.extend(_detect_privesc_tools_strings(strings, processes))

    # 6. Scheduled task SYSTEM abuse
    indicators.extend(_detect_scheduled_task_privesc(processes, scheduled_tasks))

    # 7. YARA matches
    indicators.extend(_detect_yarascan_privesc(yarascan_results))

    # 8. Dangerous Privileges
    indicators.extend(_detect_dangerous_privileges(privileges))

    # Deduplicate by (pid, indicator_type, description prefix)
    unique = {
        (i.pid, str(i.indicator_type), i.description[:80]): i
        for i in indicators
    }
    return list(unique.values())