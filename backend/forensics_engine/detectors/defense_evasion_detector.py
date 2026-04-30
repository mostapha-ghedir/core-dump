# backend/forensics_engine/detectors/defense_evasion_detector.py
"""
Advanced Defense Evasion Detector - Professional Version
=========================================================
Comprehensive detection for all defense evasion attack patterns.

Detection Techniques:
1.  Defender/AV Disabling (Registry keys, PowerShell cmdlets, sc.exe)
2.  Event Log Clearing & Tampering (wevtutil, Clear-EventLog, auditpol)
3.  AMSI Bypass (reflection patching, AMSI provider removal)
4.  ETW Bypass (NtTraceControl, provider disabling, patch via reflection)
5.  Firewall Disabling/Bypassing (netsh, Set-NetFirewallProfile)
6.  Process Masquerading (ppid spoofing, binary path spoofing)
7.  Timestomping (SetFileInformationByHandle, PowerShell [IO.File])
8.  Indicator Removal (file deletion, MFT manipulation, USN journal)
9.  DLL Hijacking & Side-Loading (search order abuse)
10. Obfuscation Detection (encoded commands, environment variable stacking)
11. Binary Padding / Packing (high entropy PE sections)
12. Security Tool Tampering (Sysmon, EDR driver unloading)
13. Shadow Copy Deletion (vssadmin, wmic shadowcopy)
14. YARA + String signature detection (evasion frameworks)
"""

import re
import math
from typing import List, Dict, Any, Set, Optional, Tuple
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, RegistryKeyModel, SuspiciousStringModel,
    EntropyRegionModel, DLLModel, ServiceModel, HandleModel,
    DefenseEvasionIndicatorModel, DefenseEvasionIndicatorType,
    RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    TRUSTED_SYSTEM_PROCESSES
)


# ============================================================================
# DEFENDER / AV DISABLING PATTERNS
# ============================================================================

DEFENDER_CMD_PATTERNS = [
    # Real-time protection
    (r'Set-MpPreference\s+.*-DisableRealtimeMonitoring\s+\$true', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Real-time Protection Disabled via PowerShell", ["T1562.001"], 9),
    (r'Set-MpPreference\s+.*-DisableBehaviorMonitoring\s+\$true', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Behavior Monitoring Disabled", ["T1562.001"], 9),
    (r'Set-MpPreference\s+.*-DisableIOAVProtection\s+\$true', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender IOAV Protection Disabled", ["T1562.001"], 8),
    (r'Set-MpPreference\s+.*-DisableScriptScanning\s+\$true', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Script Scanning Disabled", ["T1562.001"], 8),
    # Exclusion paths
    (r'Add-MpPreference\s+.*-ExclusionPath', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Exclusion Path Added", ["T1562.001"], 7),
    (r'Add-MpPreference\s+.*-ExclusionProcess', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Exclusion Process Added", ["T1562.001"], 7),
    # Service manipulation
    (r'sc(\.exe)?\s+(stop|delete|config)\s+(windefend|mpssvc|wscsvc|mssecflt)', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "Windows Security Service Stopped/Deleted", ["T1562.001"], 9),
    (r'net\s+stop\s+(windefend|mpssvc|wscsvc|sense)', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "AV/EDR Service Stopped via net stop", ["T1562.001"], 9),
    # Third-party AV
    (r'sc(\.exe)?\s+(stop|delete)\s+(avgnt|avguard|mbam|mbamservice|SepMasterService|mcshield|nod32|kavfs)', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "Third-party AV service stopped", ["T1562.001"], 8),
    # Tamper protection via reg
    (r'reg\s+add.*DisableTamperProtection.*1', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Tamper Protection Disabled via Registry", ["T1562.001"], 9),
]

# ============================================================================
# AMSI BYPASS PATTERNS
# ============================================================================

AMSI_BYPASS_PATTERNS = [
    (r'amsicontext|amsiscanbuffer|amsiutils', DefenseEvasionIndicatorType.AMSI_BYPASS, "AMSI function reference for patching", ["T1562.001"], 8),
    (r'\[ref\]\.assembly.*amsi', DefenseEvasionIndicatorType.AMSI_BYPASS, "AMSI bypass via reflection", ["T1562.001"], 9),
    (r'amsi\.dll.*virtualprotect|virtualprotect.*amsi', DefenseEvasionIndicatorType.AMSI_BYPASS, "AMSI.dll memory patching via VirtualProtect", ["T1562.001"], 9),
    (r'remove-item.*amsi|unload.*amsi', DefenseEvasionIndicatorType.AMSI_BYPASS, "AMSI provider removal", ["T1562.001"], 8),
    (r'set.*amsicontext.*0x00|nil.*amsicontext', DefenseEvasionIndicatorType.AMSI_BYPASS, "AMSI context null patch", ["T1562.001"], 9),
    (r'invoke-amsibypass|bypass.*amsi|amsi.*bypass', DefenseEvasionIndicatorType.AMSI_BYPASS, "AMSI bypass utility invocation", ["T1562.001"], 9),
    (r'mattfessel|rasta-mouse.*amsi|rastamouse', DefenseEvasionIndicatorType.AMSI_BYPASS, "Known AMSI bypass author/tool signature", ["T1562.001"], 8),
]

# ============================================================================
# ETW BYPASS PATTERNS
# ============================================================================

ETW_BYPASS_PATTERNS = [
    (r'ntTraceevent|nttraceeventwrite', DefenseEvasionIndicatorType.ETW_BYPASS, "ETW trace event tampering", ["T1562.006"], 8),
    (r'etw.*patch|patch.*etw', DefenseEvasionIndicatorType.ETW_BYPASS, "ETW patching attempt", ["T1562.006"], 8),
    (r'\[runtime\.interopservices\.marshal\].*writebyte.*etwplogtracevent', DefenseEvasionIndicatorType.ETW_BYPASS, "ETW function patch via Marshal.WriteByte", ["T1562.006"], 9),
    (r'logman.*stop.*etw|logman.*delete.*trace', DefenseEvasionIndicatorType.ETW_BYPASS, "ETW session stopped via logman", ["T1562.006"], 7),
    (r'autologger.*disables?|disableauthoritycheckforetw', DefenseEvasionIndicatorType.ETW_BYPASS, "ETW AutoLogger disabled", ["T1562.006"], 8),
]

# ============================================================================
# FIREWALL DISABLE PATTERNS
# ============================================================================

FIREWALL_CMD_PATTERNS = [
    (r'netsh\s+advfirewall\s+(set\s+allprofiles|firewall)\s+state\s+off', DefenseEvasionIndicatorType.FIREWALL_DISABLE, "Windows Firewall Disabled via netsh", ["T1562.004"], 9),
    (r'netsh\s+firewall\s+set\s+opmode\s+disable', DefenseEvasionIndicatorType.FIREWALL_DISABLE, "Legacy Firewall Disabled", ["T1562.004"], 9),
    (r'Set-NetFirewallProfile\s+.*-Enabled\s+False', DefenseEvasionIndicatorType.FIREWALL_DISABLE, "Windows Firewall Disabled via PowerShell", ["T1562.004"], 9),
    (r'netsh\s+advfirewall\s+firewall\s+add\s+rule.*allow', DefenseEvasionIndicatorType.FIREWALL_DISABLE, "Firewall Exception Rule Added", ["T1562.004"], 6),
]

# ============================================================================
# EVENT LOG CLEARING PATTERNS
# ============================================================================

LOG_CLEAR_PATTERNS = [
    (r'wevtutil(\.exe)?\s+cl\s+(security|system|application|microsoft-windows)', DefenseEvasionIndicatorType.LOG_CLEARING, "Windows Event Log Cleared via wevtutil", ["T1070.001"], 9),
    (r'Clear-EventLog\s+-LogName\s+(Security|System|Application)', DefenseEvasionIndicatorType.LOG_CLEARING, "Event Log Cleared via PowerShell", ["T1070.001"], 9),
    (r'wevtutil(\.exe)?\s+el\s*\|.*wevtutil\s+cl', DefenseEvasionIndicatorType.LOG_CLEARING, "Mass Event Log Clearing (enumerate + clear)", ["T1070.001"], 10),
    (r'auditpol(\.exe)?\s+/set.*disable|auditpol.*success:disable.*failure:disable', DefenseEvasionIndicatorType.LOG_CLEARING, "Audit Policy Disabled via auditpol", ["T1562.002"], 9),
    (r'Remove-Item.*\\Windows\\System32\\winevt\\Logs', DefenseEvasionIndicatorType.LOG_CLEARING, "EVTX Log Files Deleted", ["T1070.001"], 10),
]

# ============================================================================
# SECURITY TOOL TAMPERING PATTERNS
# ============================================================================

SECURITY_TOOL_PATTERNS = [
    (r'fltMC(\.exe)?\s+unload\s+SysmonDrv', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "Sysmon Driver Unloaded via fltMC", ["T1562.001"], 10),
    (r'sc(\.exe)?\s+(stop|delete)\s+sysmon(drv)?', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "Sysmon Service Stopped", ["T1562.001"], 10),
    (r'kill.*sysmon|taskkill.*sysmon', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "Sysmon Process Killed", ["T1562.001"], 9),
    (r'sc(\.exe)?\s+(stop|delete)\s+(cbdefense|csc|csfalconservice|falconservice|cyserver|csagent)', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "EDR/AV Service Stopped (CrowdStrike/Carbon Black)", ["T1562.001"], 10),
    (r'sc(\.exe)?\s+(stop|delete)\s+(cylancesvc|vectra|darktrace|sentinelagent|sfc\.exe)', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "EDR Service Stopped (Cylance/Sentinel/Vectra)", ["T1562.001"], 10),
    (r'bcdedit(\.exe)?\s+.*/set\s+{.*}\s+nointegritychecks\s+on', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "Driver Signature Enforcement Disabled (bcdedit)", ["T1562.001"], 9),
    (r'bcdedit(\.exe)?\s+/set\s+testsigning\s+on', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "Test Signing Enabled (bypass driver signing)", ["T1562.001"], 8),
]

# ============================================================================
# TIMESTOMPING PATTERNS
# ============================================================================

TIMESTOMP_PATTERNS = [
    (r'timestomp|touch\s+.*-t\s+\d{12}', DefenseEvasionIndicatorType.TIMESTOMPING, "Timestomp tool detected", ["T1070.006"], 9),
    (r'SetFileInformationByHandle.*FileBasicInfo|SetFileTime', DefenseEvasionIndicatorType.TIMESTOMPING, "SetFileTime/FileBasicInfo timestamp manipulation", ["T1070.006"], 7),
    (r'\[system\.io\.file\]::setlastaccesstime|\[system\.io\.file\]::setcreationtime|\[system\.io\.file\]::setlastwritetime', DefenseEvasionIndicatorType.TIMESTOMPING, "PowerShell file timestamp manipulation", ["T1070.006"], 8),
    (r'metasploit.*timestomp|meterpreter.*timestomp', DefenseEvasionIndicatorType.TIMESTOMPING, "Meterpreter timestomp command", ["T1070.006"], 9),
]

# ============================================================================
# OBFUSCATION PATTERNS
# ============================================================================

OBFUSCATION_PATTERNS = [
    (r'-enc(oded)?command\s+[A-Za-z0-9+/=]{30,}', DefenseEvasionIndicatorType.OBFUSCATION, "PowerShell encoded command (-EncodedCommand)", ["T1027"], 7),
    (r'set\s+[a-z0-9]+=[^&]+&&.*%[a-z0-9]+:', DefenseEvasionIndicatorType.OBFUSCATION, "Environment variable stacking obfuscation", ["T1027"], 7),
    (r'invoke-expression.*\[char\]', DefenseEvasionIndicatorType.OBFUSCATION, "IEX char-cast obfuscation", ["T1027"], 8),
    (r'&\(gc\s+.*\)|iex\s+\(gc\s+', DefenseEvasionIndicatorType.OBFUSCATION, "PowerShell Get-Content + IEX obfuscation", ["T1027"], 7),
    (r'\$env:[a-z]+\[.+\]-join|join.*\$env:', DefenseEvasionIndicatorType.OBFUSCATION, "Environment variable string joining obfuscation", ["T1027"], 7),
    (r'cmd(\.exe)?\s+/c.*\^[a-z].*\^', DefenseEvasionIndicatorType.OBFUSCATION, "CMD.exe caret obfuscation", ["T1027"], 6),
    (r'str_rot13|base64|frombase64string', DefenseEvasionIndicatorType.OBFUSCATION, "String encoding/rotation obfuscation", ["T1027"], 5),
]

# ============================================================================
# LOLBIN & FILELESS PATTERNS
# ============================================================================

LOLBIN_PATTERNS = [
    (r'mshta(\.exe)?\s+javascript|mshta(\.exe)?\s+http', DefenseEvasionIndicatorType.OBFUSCATION, "Mshta executing remote/script payload", ["T1218.005"], 8),
    (r'certutil(\.exe)?\s+-urlcache\s+-split', DefenseEvasionIndicatorType.OBFUSCATION, "Certutil downloading payload", ["T1105"], 7),
    (r'certutil(\.exe)?\s+-decode', DefenseEvasionIndicatorType.OBFUSCATION, "Certutil decoding payload", ["T1140"], 7),
    (r'bitsadmin(\.exe)?\s+/transfer', DefenseEvasionIndicatorType.OBFUSCATION, "Bitsadmin downloading payload", ["T1197"], 6),
]

# ============================================================================
# SHADOW COPY DELETION (overlaps with Ransomware but critical for evasion)
# ============================================================================

SHADOW_COPY_PATTERNS = [
    (r'vssadmin(\.exe)?\s+delete\s+shadows', DefenseEvasionIndicatorType.LOG_CLEARING, "Shadow Copies Deleted via vssadmin", ["T1490"], 10),
    (r'vssadmin(\.exe)?\s+resize\s+shadowstorage.*maxsize=', DefenseEvasionIndicatorType.LOG_CLEARING, "Shadow Storage Resized (preventing new copies)", ["T1490"], 8),
    (r'wmic\s+shadowcopy\s+delete', DefenseEvasionIndicatorType.LOG_CLEARING, "Shadow Copies Deleted via WMIC", ["T1490"], 10),
    (r'wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)', DefenseEvasionIndicatorType.LOG_CLEARING, "Windows Backup Catalog Deleted", ["T1490"], 9),
    (r'bcdedit(\.exe)?\s+.*/set\s+.*recoveryenabled\s+no', DefenseEvasionIndicatorType.LOG_CLEARING, "Windows Recovery Disabled via bcdedit", ["T1490"], 8),
]

# ============================================================================
# INDICATOR REMOVAL
# ============================================================================

INDICATOR_REMOVAL_PATTERNS = [
    (r'del(ete)?\s+.*/[qfsQ].*\.(log|evtx|etl)', DefenseEvasionIndicatorType.LOG_CLEARING, "Log files deleted", ["T1070.004"], 7),
    (r'Remove-Item\s+.*Recurse.*Force.*\.(log|tmp|etl|evtx)', DefenseEvasionIndicatorType.LOG_CLEARING, "Recursive log file deletion via PowerShell", ["T1070.004"], 8),
    (r'sdelete(\.exe)?', DefenseEvasionIndicatorType.LOG_CLEARING, "SDelete secure deletion tool", ["T1070.004"], 7),
    (r'cipher(\.exe)?\s+/w:', DefenseEvasionIndicatorType.LOG_CLEARING, "Cipher.exe free space wipe", ["T1070.004"], 7),
    (r'fsutil(\.exe)?\s+usn\s+deletejournal', DefenseEvasionIndicatorType.LOG_CLEARING, "USN Journal Deleted (hides file activity)", ["T1070.004"], 9),
]

# ============================================================================
# REGISTRY TAMPERING
# ============================================================================

REGISTRY_TAMPER_PATTERNS = [
    # Defender disable keys
    (r'Microsoft\\Windows Defender\\DisableAntiSpyware', '1', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Disabled via Registry (DisableAntiSpyware)", ["T1562.001"]),
    (r'Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring', '1', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Real-time Monitoring Disabled via Registry", ["T1562.001"]),
    (r'Microsoft\\Windows Defender\\Real-Time Protection\\DisableBehaviorMonitoring', '1', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Behavior Monitoring Disabled via Registry", ["T1562.001"]),
    (r'Policies\\Microsoft\\Windows Defender\\DisableAntiSpyware', '1', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "Defender Disabled via GPO Registry Key", ["T1562.001"]),
    # Firewall disable keys
    (r'SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy.*EnableFirewall', '0', DefenseEvasionIndicatorType.FIREWALL_DISABLE, "Windows Firewall Disabled via Registry", ["T1562.004"]),
    # UAC disable (evasion technique)
    (r'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA', '0', DefenseEvasionIndicatorType.DEFENDER_DISABLE, "UAC Disabled via Registry (EnableLUA=0)", ["T1548.002"]),
    # Safe Mode bypass (some ransomware/evasion)
    (r'HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot', '', DefenseEvasionIndicatorType.SECURITY_SERVICE_STOP, "SafeBoot registry modification (AV bypass)", ["T1562.001"]),
]

# ============================================================================
# KNOWN EVASION TOOL SIGNATURES (strings)
# ============================================================================

EVASION_TOOL_SIGNATURES = {
    "Invoke-Obfuscation": {
        "patterns": [r'invoke-obfuscat', r'invoke-obfuscation'],
        "mitre": ["T1027"],
        "severity": RiskLevel.HIGH
    },
    "AMSI Bypass (Rasta Mouse)": {
        "patterns": [r'rastamouse', r'amsibypass.*reflection', r'amsiutils.*null'],
        "mitre": ["T1562.001"],
        "severity": RiskLevel.CRITICAL
    },
    "Chameleon (ETW/AMSI)": {
        "patterns": [r'chameleon.*amsi', r'chameleon.*etw'],
        "mitre": ["T1562.006", "T1562.001"],
        "severity": RiskLevel.CRITICAL
    },
    "ScareCrow (payload obfuscation)": {
        "patterns": [r'scarecrow'],
        "mitre": ["T1027"],
        "severity": RiskLevel.HIGH
    },
    "Donut (shellcode generator)": {
        "patterns": [r'\bdonu[Tt]\b', r'donut.*shellcode'],
        "mitre": ["T1027.002"],
        "severity": RiskLevel.CRITICAL
    },
    "PowerSploit (Evasion)": {
        "patterns": [r'invoke-mimikatz', r'invoke-shellcode', r'invoke-dllinjection'],
        "mitre": ["T1027"],
        "severity": RiskLevel.CRITICAL
    },
    "Veil Framework": {
        "patterns": [r'veil-evasion', r'veilframework'],
        "mitre": ["T1027"],
        "severity": RiskLevel.HIGH
    },
}

# ============================================================================
# WHITELISTS
# ============================================================================

LEGITIMATE_ADMIN_PROCESSES = {
    'svchost.exe', 'services.exe', 'msiexec.exe', 'poqexec.exe',
    'TiWorker.exe', 'TrustedInstaller.exe', 'wuauclt.exe', 'wusa.exe',
    'MicrosoftEdgeUpdate.exe', 'GoogleUpdate.exe'
}

# Minimum obfuscation payload length to avoid FP on short encoded strings
MIN_ENCODED_CMD_LENGTH = 40


# ============================================================================
# SCORING ENGINE
# ============================================================================

def _score_defense_evasion(name: str, cmd: str) -> Tuple[int, List[str], List[str], DefenseEvasionIndicatorType]:
    """
    Multi-factor scoring for defense evasion detection.
    Returns (score, reasons, mitre_techniques, dominant_indicator_type).
    """
    score = 0
    reasons = []
    mitre = []
    dominant_type = DefenseEvasionIndicatorType.DEFENDER_DISABLE

    ALL_PATTERNS = (
        DEFENDER_CMD_PATTERNS +
        AMSI_BYPASS_PATTERNS +
        ETW_BYPASS_PATTERNS +
        FIREWALL_CMD_PATTERNS +
        LOG_CLEAR_PATTERNS +
        SECURITY_TOOL_PATTERNS +
        TIMESTOMP_PATTERNS +
        OBFUSCATION_PATTERNS +
        LOLBIN_PATTERNS +
        SHADOW_COPY_PATTERNS +
        INDICATOR_REMOVAL_PATTERNS
    )

    for pattern, ind_type, desc, techniques, weight in ALL_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            score += weight
            reasons.append(desc)
            mitre.extend(techniques)
            dominant_type = ind_type

    # Boost: scripting engine + evasion pattern
    if name.lower() in ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe']:
        if score > 0:
            score += 2
            reasons.append(f"Scripting engine ({name}) executing evasion")

    return score, reasons, list(set(mitre)), dominant_type


# ============================================================================
# SUB-DETECTION FUNCTIONS
# ============================================================================

def _detect_command_evasion(
    processes: List[ProcessModel]
) -> List[DefenseEvasionIndicatorModel]:
    """Score-based command line analysis for defense evasion."""
    indicators = []
    seen = set()

    for proc in processes:
        if isinstance(proc, dict):
            pid = proc.get('pid', 0)
            name = proc.get('name', 'unknown')
            cmd = proc.get('command_line') or ""
        else:
            pid = proc.pid
            name = proc.name
            cmd = proc.command_line or ""

        if not cmd:
            continue

        if name.lower() in LEGITIMATE_ADMIN_PROCESSES:
            continue

        score, reasons, mitre, ind_type = _score_defense_evasion(name, cmd)

        if score >= 6:
            dedup_key = (pid, ind_type, reasons[0] if reasons else "")
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            severity = RiskLevel.CRITICAL if score >= 10 else RiskLevel.HIGH if score >= 7 else RiskLevel.MEDIUM
            confidence = IndicatorConfidence.CONFIRMED if score >= 10 else IndicatorConfidence.HIGH if score >= 7 else IndicatorConfidence.MEDIUM

            indicators.append(DefenseEvasionIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=ind_type,
                description=f"Defense evasion (score={score}): {' | '.join(reasons)}",
                command=cmd[:250],
                severity=severity,
                confidence=confidence,
                attack_stage=AttackStage.DEFENSE_EVASION,
                mitre_tactics=["Defense Evasion"],
                mitre_techniques=mitre or ["T1562"],
                is_suspicious=True,
                flags=["evasion"] + [r.lower().replace(' ', '_')[:30] for r in reasons[:2]]
            ))

    return indicators


def _detect_registry_evasion(
    registry: List[RegistryKeyModel]
) -> List[DefenseEvasionIndicatorModel]:
    """Detect defense evasion via registry key modifications."""
    indicators = []

    for reg in registry:
        path = reg.get('path', '') if isinstance(reg, dict) else reg.path
        val = str(reg.get('value_data', '') if isinstance(reg, dict) else reg.value_data)

        for reg_pattern, target_val, ind_type, desc, mitre in REGISTRY_TAMPER_PATTERNS:
            if re.search(reg_pattern, path, re.IGNORECASE):
                # Only flag if value matches OR no value constraint given
                if not target_val or target_val in val:
                    indicators.append(DefenseEvasionIndicatorModel(
                        pid=0,
                        process_name="Registry",
                        indicator_type=ind_type,
                        description=f"{desc}: {path} = {val[:80]}",
                        command=f"Value: {val}",
                        severity=RiskLevel.CRITICAL,
                        confidence=IndicatorConfidence.CONFIRMED,
                        attack_stage=AttackStage.DEFENSE_EVASION,
                        mitre_tactics=["Defense Evasion"],
                        mitre_techniques=mitre,
                        is_suspicious=True,
                        flags=["evasion", "registry_tamper"]
                    ))

    return indicators


def _detect_high_entropy_pe(
    entropy_regions: List[EntropyRegionModel],
    processes: List[ProcessModel]
) -> List[DefenseEvasionIndicatorModel]:
    """
    Detect packed/obfuscated binaries via high entropy in executable
    private memory sections (packing / obfuscation indicator).
    """
    indicators = []

    ENTROPY_THRESHOLD = 7.2
    LEGITIMATE_HIGH_ENTROPY = {
        'chrome.exe', 'msedge.exe', 'firefox.exe', 'onedrive.exe',
        'teams.exe', 'outlook.exe', 'lsass.exe', 'svchost.exe'
    }

    for region in entropy_regions:
        entropy = region.get('entropy', 0) if isinstance(region, dict) else getattr(region, 'entropy', 0)
        protection = region.get('protection', '') if isinstance(region, dict) else getattr(region, 'protection', '')
        private_memory = region.get('private_memory', False) if isinstance(region, dict) else getattr(region, 'private_memory', False)
        pid = region.get('pid', 0) if isinstance(region, dict) else getattr(region, 'pid', 0)
        proc_name = region.get('process_name', 'unknown') if isinstance(region, dict) else getattr(region, 'process_name', 'unknown') or 'unknown'

        if is_trusted_process(proc_name) or proc_name.lower() in LEGITIMATE_HIGH_ENTROPY:
            continue

        if entropy > ENTROPY_THRESHOLD and protection and "execute" in protection.lower() and private_memory:
            indicators.append(DefenseEvasionIndicatorModel(
                pid=pid,
                process_name=proc_name,
                indicator_type=DefenseEvasionIndicatorType.OBFUSCATION,
                description=f"High entropy ({entropy:.2f}) executable private memory - packed/obfuscated code: {proc_name}",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                attack_stage=AttackStage.DEFENSE_EVASION,
                mitre_tactics=["Defense Evasion"],
                mitre_techniques=["T1027.002"],
                is_suspicious=True,
                flags=["evasion", "high_entropy", "packed_binary"]
            ))

    return indicators


def _detect_evasion_tool_signatures(
    strings: List[SuspiciousStringModel],
    processes: List[ProcessModel]
) -> List[DefenseEvasionIndicatorModel]:
    """Detect known evasion tools via string signatures."""
    indicators = []

    str_values = []
    for s in strings:
        val = s.get('value', '') if isinstance(s, dict) else getattr(s, 'value', '')
        pid = s.get('pid', 0) if isinstance(s, dict) else getattr(s, 'pid', 0)
        proc = s.get('process_name', 'unknown') if isinstance(s, dict) else getattr(s, 'process_name', 'unknown')
        str_values.append((val, pid, proc))

    for tool_name, info in EVASION_TOOL_SIGNATURES.items():
        for val, pid, proc_name in str_values:
            for pattern in info["patterns"]:
                if re.search(pattern, val, re.IGNORECASE):
                    indicators.append(DefenseEvasionIndicatorModel(
                        pid=pid,
                        process_name=proc_name,
                        indicator_type=DefenseEvasionIndicatorType.OBFUSCATION,
                        description=f"Evasion tool detected: {tool_name} | Signature: {val[:100]}",
                        severity=info["severity"],
                        confidence=IndicatorConfidence.HIGH,
                        attack_stage=AttackStage.DEFENSE_EVASION,
                        mitre_tactics=["Defense Evasion"],
                        mitre_techniques=info["mitre"],
                        is_suspicious=True,
                        flags=["evasion", "tool_signature", tool_name.lower().replace(" ", "_")]
                    ))
                    break

    return indicators


def _detect_dll_hijacking(
    dlls: List[DLLModel],
    processes: List[ProcessModel]
) -> List[DefenseEvasionIndicatorModel]:
    """
    Detect DLL side-loading / hijacking by checking if known Windows DLLs
    are loaded from non-system paths.
    """
    indicators = []

    KNOWN_SYSTEM_DLLS = {
        'ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'user32.dll',
        'advapi32.dll', 'shell32.dll', 'ole32.dll', 'combase.dll',
        'msvcrt.dll', 'ws2_32.dll', 'crypt32.dll', 'secur32.dll',
        'wintrust.dll', 'version.dll', 'dbghelp.dll', 'cryptsp.dll'
    }

    SYSTEM_DLL_PATHS = [
        r'c:\\windows\\system32\\',
        r'c:\\windows\\syswow64\\',
        r'c:\\windows\\winsxs\\'
    ]

    for dll in dlls:
        dll_name = (dll.get('name', '') if isinstance(dll, dict) else getattr(dll, 'name', '')).lower()
        dll_path = (dll.get('path', '') if isinstance(dll, dict) else getattr(dll, 'path', '')).lower()
        pid = dll.get('pid', 0) if isinstance(dll, dict) else getattr(dll, 'pid', 0)
        proc_name = dll.get('process_name', 'unknown') if isinstance(dll, dict) else getattr(dll, 'process_name', 'unknown')

        if not dll_name or not dll_path:
            continue

        # Check if this is a known system DLL loaded from non-system path
        if dll_name in KNOWN_SYSTEM_DLLS:
            is_system_path = any(dll_path.startswith(p) for p in SYSTEM_DLL_PATHS)
            if not is_system_path:
                indicators.append(DefenseEvasionIndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=DefenseEvasionIndicatorType.DLL_HIJACKING,
                    description=f"Known system DLL '{dll_name}' loaded from non-system path: {dll_path[:150]}",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.DEFENSE_EVASION,
                    mitre_tactics=["Defense Evasion", "Privilege Escalation"],
                    mitre_techniques=["T1574.001", "T1574.002"],
                    is_suspicious=True,
                    flags=["evasion", "dll_hijacking", dll_name]
                ))

    return indicators


def _detect_process_masquerading(
    processes: List[ProcessModel]
) -> List[DefenseEvasionIndicatorModel]:
    """
    Detect process masquerading: processes using names of system binaries
    but running from non-system paths.
    """
    indicators = []

    SYSTEM_BINARY_NAMES = {
        'svchost.exe': [r'c:\\windows\\system32\\svchost\.exe'],
        'lsass.exe': [r'c:\\windows\\system32\\lsass\.exe'],
        'csrss.exe': [r'c:\\windows\\system32\\csrss\.exe'],
        'services.exe': [r'c:\\windows\\system32\\services\.exe'],
        'winlogon.exe': [r'c:\\windows\\system32\\winlogon\.exe'],
        'explorer.exe': [r'c:\\windows\\explorer\.exe'],
        'taskhostw.exe': [r'c:\\windows\\system32\\taskhostw\.exe'],
    }

    for proc in processes:
        if isinstance(proc, dict):
            pid = proc.get('pid', 0)
            name = proc.get('name', 'unknown').lower()
            path = proc.get('path', '') or proc.get('image_path', '') or ""
        else:
            pid = proc.pid
            name = (proc.name or 'unknown').lower()
            path = getattr(proc, 'path', '') or getattr(proc, 'image_path', '') or ""

        if name not in SYSTEM_BINARY_NAMES or not path:
            continue

        valid_paths = SYSTEM_BINARY_NAMES[name]
        is_legitimate = any(re.match(p, path.lower()) for p in valid_paths)

        if not is_legitimate:
            indicators.append(DefenseEvasionIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=DefenseEvasionIndicatorType.PROCESS_MASQUERADING,
                description=f"Process masquerading: '{name}' running from non-standard path: {path[:150]}",
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.DEFENSE_EVASION,
                mitre_tactics=["Defense Evasion"],
                mitre_techniques=["T1036.005"],
                is_suspicious=True,
                flags=["evasion", "masquerading", f"fake_{name.replace('.', '_')}"]
            ))

    return indicators


def _detect_yarascan_evasion(
    yarascan_results: List[dict]
) -> List[DefenseEvasionIndicatorModel]:
    """Detect defense evasion tools via YARA matches."""
    indicators = []

    YARA_EVASION_PATTERNS = {
        "Invoke-Obfuscation": [r'invoke.obfuscat'],
        "AMSI Bypass": [r'amsibypass', r'amsi.patch', r'amsiutils.*null'],
        "ETW Bypass": [r'etwbypass', r'etw.patch'],
        "Donut": [r'\bdonu[Tt]\b'],
        "ScareCrow": [r'scarecrow'],
        "Mimikatz (Evasion)": [r'mimikatz', r'sekurlsa', r'wce.exe'],
        "Generic Defense Evasion": [r'Defense_', r'Evasion_', r'Anti_Forensic', r'Clear_Log'],
    }

    for yara in yarascan_results:
        rule_name = yara.get('rule', '').lower()
        pid = yara.get('pid', 0)
        proc_name = yara.get('process_name', 'unknown')

        for tool, patterns in YARA_EVASION_PATTERNS.items():
            if any(re.search(p, rule_name) for p in patterns):
                indicators.append(DefenseEvasionIndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=DefenseEvasionIndicatorType.OBFUSCATION,
                    description=f"YARA detected evasion tool: {tool} (rule: {rule_name})",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    attack_stage=AttackStage.DEFENSE_EVASION,
                    mitre_tactics=["Defense Evasion"],
                    mitre_techniques=["T1027", "T1562"],
                    is_suspicious=True,
                    flags=["evasion", "yara", tool.lower().replace(" ", "_")]
                ))
                break

    return indicators


# ============================================================================
# MAIN DETECTION FUNCTION
# ============================================================================

def detect_defense_evasion(
    processes: List[ProcessModel],
    registry: List[RegistryKeyModel] = None,
    strings: List[SuspiciousStringModel] = None,
    entropy_regions: List[EntropyRegionModel] = None,
    dlls: List[DLLModel] = None,
    yarascan_results: List[dict] = None,
) -> List[DefenseEvasionIndicatorModel]:
    """
    Comprehensive Defense Evasion Detection
    ========================================
    Detects all types of defense evasion:
    - Defender/AV disabling (PowerShell cmdlets, sc.exe, registry)
    - AMSI bypass (reflection patching, provider removal)
    - ETW bypass (NtTraceControl, session disabling)
    - Firewall disabling (netsh, PowerShell, registry)
    - Event log clearing (wevtutil, Clear-EventLog, auditpol)
    - Security tool tampering (Sysmon, CrowdStrike, Cylance)
    - Timestomping (SetFileTime, PowerShell IO methods)
    - Obfuscation (encoded commands, var stacking, char casting)
    - Shadow copy / backup deletion
    - Indicator removal (log/USN deletion, SDelete)
    - DLL hijacking / side-loading
    - Process masquerading (fake system process paths)
    - Packed/obfuscated binary detection (high entropy)
    - Tool signatures (Invoke-Obfuscation, Donut, Veil, ScareCrow)
    - YARA rule matches
    """
    indicators = []

    registry = registry or []
    strings = strings or []
    entropy_regions = entropy_regions or []
    dlls = dlls or []
    yarascan_results = yarascan_results or []

    # 1. Command-line analysis (scored multi-pattern)
    indicators.extend(_detect_command_evasion(processes))

    # 2. Registry tampering
    indicators.extend(_detect_registry_evasion(registry))

    # 3. High-entropy PE sections (packed/obfuscated)
    indicators.extend(_detect_high_entropy_pe(entropy_regions, processes))

    # 4. Evasion tool string signatures
    indicators.extend(_detect_evasion_tool_signatures(strings, processes))

    # 5. DLL hijacking / side-loading
    indicators.extend(_detect_dll_hijacking(dlls, processes))

    # 6. Process masquerading
    indicators.extend(_detect_process_masquerading(processes))

    # 7. YARA matches
    indicators.extend(_detect_yarascan_evasion(yarascan_results))

    # Deduplicate by (pid, indicator_type, description prefix)
    unique = {
        (i.pid, str(i.indicator_type), i.description[:80]): i
        for i in indicators
    }
    return list(unique.values())