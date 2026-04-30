# backend/forensics_engine/detectors/powershell_detector.py
"""
Advanced PowerShell Threat Detector - Enhanced Version
=======================================================
Fixed Issues:
1. False positives on legitimate PowerShell usage
2. Over-detection on system PowerShell commands
3. Missing proper context-aware detection

Detection Techniques:
1. Encoded Commands (-enc, -encodedcommand)
2. Download Cradles (DownloadString, DownloadFile)
3. Reflective Loading (FromBase64String, IEX, Reflection)
4. AMSI Bypass Attempts
5. Suspicious cmdlets and scripts
"""

import re
import base64
from typing import List, Optional, Dict, Any
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, SuspiciousStringModel, RegistryKeyModel, 
    PowerShellThreatModel, PowerShellThreatType, RiskLevel,
    IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import is_trusted_process

# Legitimate PowerShell operations - don't flag these
LEGITIMATE_POWERSHELL_PATTERNS = {
    'Get-Help', 'Get-Command', 'Get-Member', 'Get-Process', 'Get-Service',
    'Get-ChildItem', 'Get-Content', 'Get-Item', 'Get-Location', 'Get-Date',
    'Select-Object', 'Where-Object', 'ForEach-Object', 'Sort-Object',
    'Out-Host', 'Write-Host', 'Write-Output', 'Write-Line',
    'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Core',
    'WindowsPowerShell\\v1.0\\Modules\\',
}

# PowerShell cmdlets that are commonly used by malware
MALICIOUS_POWERSHELL_CMDLETS = [
    'Invoke-Expression', 'IEX', 'FromBase64String',
    'DownloadString', 'DownloadFile', 'Invoke-WebRequest', 'Invoke-RestMethod',
    'New-Object.*Net.WebClient', 'Start-Process', 'Stop-Process',
    'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty',
    'Set-ExecutionPolicy', 'Set-MpPreference',
    'Add-MpPreference', 'Disable-WindowsOptionalFeature',
    'bypass', '-nop', '-w hidden', '-w hidden -nop',
    '-enc ', '-encodedcommand ',
    '-WindowStyle Hidden', '-NoProfile -NonInteractive',
]

# Dangerous command combinations
DANGEROUS_COMBINATIONS = [
    ('FromBase64String', 'IEX', 'Encoded payload'),
    ('DownloadString', 'IEX', 'Download cradle'),
    ('DownloadFile', 'Remove-Item', 'File download + cleanup'),
    ('Set-ExecutionPolicy', 'bypass', 'Execution policy bypass'),
    ('Add-MpPreference', 'Exclusion', 'Defender exclusion'),
    ('-enc', 'powershell', 'Nested encoded command'),
    ('New-Service', 'BinaryPathName', 'New service creation'),
    ('New-ScheduledTask', 'Action', 'Scheduled task creation'),
]


def _decode_base64(s: str) -> Optional[str]:
    """Decodes a base64 string, handling common PowerShell formats."""
    try:
        return base64.b64decode(s).decode('utf-16-le', errors='ignore')
    except Exception:
        return None


def _is_legitimate_powershell(cmdline: str) -> bool:
    """Check if PowerShell command is legitimate Windows operation."""
    cmdline_lower = cmdline.lower()
    
    for legit in LEGITIMATE_POWERSHELL_PATTERNS:
        if legit.lower() in cmdline_lower:
            return True
    
    return False


def detect_powershell_threats(
    processes: List[ProcessModel], 
    strings: List[SuspiciousStringModel], 
    registry: List[RegistryKeyModel] = None
) -> List[PowerShellThreatModel]:
    """
    Enhanced PowerShell threat detection with proper whitelist support.
    """
    threats = []
    registry = registry or []
    
    # Track seen threats to avoid duplicates
    seen_threats = set()

    # 1. Analyze process command lines
    for process in processes:
        if isinstance(process, dict):
            name = process.get('name', '').lower()
            cmdline = process.get('command_line') or ""
            pid = process.get('pid', 0) or 0
        else:
            name = process.name.lower()
            cmdline = process.command_line or ""
            pid = process.pid or 0
            
        # Only check PowerShell processes
        if 'powershell.exe' not in name and 'pwsh.exe' not in name:
            continue

        if not cmdline:
            continue
        
        # Skip if command is legitimate Windows operation
        if _is_legitimate_powershell(cmdline):
            continue

        cmdline_lower = cmdline.lower()

        # Check for encoded commands - highest severity
        if re.search(r'(-enc\s+|/enc\s+|-encodedcommand|/encodedcommand)', cmdline, re.IGNORECASE):
            match = re.search(r'(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=\s]+?)(?:\s|$)', cmdline, re.IGNORECASE)
            decoded_content = None
            if match:
                encoded_part = match.group(1).strip()
                decoded_content = _decode_base64(encoded_part)
            
            threat_key = ('encoded', pid, cmdline[:30])
            if threat_key not in seen_threats:
                seen_threats.add(threat_key)
                threats.append(PowerShellThreatModel(
                    pid=pid,
                    process_name=name,
                    threat_type=PowerShellThreatType.ENCODED_COMMAND,
                    command=cmdline[:500],
                    description=f"Encoded PowerShell command detected",
                    decoded_content=decoded_content[:500] if decoded_content else None,
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.EXECUTION,
                    is_suspicious=True,
                    flags=["powershell", "encoded_command"]
                ))

        # Download cradles - high severity
        if re.search(r'(DownloadString|DownloadFile|New-Object.*Net\.WebClient)', cmdline, re.IGNORECASE):
            threat_key = ('download', pid, cmdline[:30])
            if threat_key not in seen_threats:
                seen_threats.add(threat_key)
                threats.append(PowerShellThreatModel(
                    pid=pid,
                    process_name=name,
                    threat_type=PowerShellThreatType.DOWNLOAD_CRADLE,
                    command=cmdline[:500],
                    description=f"PowerShell download cradle detected",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.COMMAND_AND_CONTROL,
                    is_suspicious=True,
                    flags=["powershell", "download_cradle"]
                ))

        # IEX/Invoke-Expression - high severity
        if re.search(r'(IEX|Invoke-Expression)', cmdline, re.IGNORECASE):
            threat_key = ('iex', pid, cmdline[:30])
            if threat_key not in seen_threats:
                seen_threats.add(threat_key)
                threats.append(PowerShellThreatModel(
                    pid=pid,
                    process_name=name,
                    threat_type=PowerShellThreatType.REFLECTION_LOAD,
                    command=cmdline[:500],
                    description=f"Dynamic code execution via IEX detected",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.EXECUTION,
                    is_suspicious=True,
                    flags=["powershell", "dynamic_execution"]
                ))

        # AMSI Bypass attempts - high severity
        if re.search(r'(bypass.*executionpolicy|-nop|-w\s+hidden)', cmdline, re.IGNORECASE):
            threat_key = ('amsi', pid, cmdline[:30])
            if threat_key not in seen_threats:
                seen_threats.add(threat_key)
                threats.append(PowerShellThreatModel(
                    pid=pid,
                    process_name=name,
                    threat_type=PowerShellThreatType.AMSI_BYPASS,
                    command=cmdline[:500],
                    description=f"Possible security bypass detected in PowerShell command",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    attack_stage=AttackStage.DEFENSE_EVASION,
                    is_suspicious=True,
                    flags=["powershell", "security_bypass"]
                ))

        # FromBase64String - high severity
        if 'FromBase64String' in cmdline:
            threat_key = ('base64', pid, cmdline[:30])
            if threat_key not in seen_threats:
                seen_threats.add(threat_key)
                threats.append(PowerShellThreatModel(
                    pid=pid,
                    process_name=name,
                    threat_type=PowerShellThreatType.REFLECTION_LOAD,
                    command=cmdline[:500],
                    description=f"Base64 decoding in PowerShell - potential fileless execution",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    attack_stage=AttackStage.EXECUTION,
                    is_suspicious=True,
                    flags=["powershell", "base64_decoding"]
                ))

    # Remove duplicates based on pid and command
    unique_threats = { (t.pid, t.command[:50]): t for t in threats }
    
    return list(unique_threats.values())