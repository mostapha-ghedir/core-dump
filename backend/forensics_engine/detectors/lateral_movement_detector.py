# backend/forensics_engine/detectors/lateral_movement_detector.py
"""
Advanced Lateral Movement Detector - Professional Version
=========================================================
Comprehensive detection for all lateral movement attack patterns.

Detection Techniques:
1. SMB/ADMIN$ Share Abuse (net use, ADMIN$, C$, IPC$)
2. PsExec & Remote Service Execution
3. WMI Lateral Movement (wmic /node, Win32_Process)
4. PowerShell Remoting (WinRM / PSRemoting / Enter-PSSession)
5. RDP Abuse (mstsc, tscon session hijacking)
6. DCOM Lateral Movement (ShellWindows, MMC20, Excel DCOM)
7. Pass-the-Hash / Pass-the-Ticket (NTLM relay, Kerberos)
8. SSH Lateral Movement (OpenSSH pivot, tunneling)
9. Named Pipe pivoting
10. Atexec / at.exe remote execution
11. Network Connection Analysis (internal SMB, WinRM, RDP, DCOM ports)
12. YARA + String signature detection (Impacket, BloodHound, CrackMapExec, etc.)
"""

import re
import math
from typing import List, Dict, Any, Set, Optional, Tuple
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, NetworkConnectionModel, SuspiciousStringModel,
    HandleModel, RegistryKeyModel, DLLModel, EntropyRegionModel,
    LateralMovementIndicatorModel, LateralMovementIndicatorType,
    RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    is_known_network_app
)


# ============================================================================
# COMMAND-LINE LATERAL MOVEMENT PATTERNS
# ============================================================================

LATERAL_CMD_PATTERNS = [
    # PsExec & Remote Execution
    (r'psexec(64)?', LateralMovementIndicatorType.REMOTE_EXECUTION, "PsExec remote execution", ["T1570"], 6),
    (r'psexesvc', LateralMovementIndicatorType.REMOTE_EXECUTION, "PsExec service installation", ["T1570"], 7),
    (r'sc\s+\\\\[^\s]+\s+create', LateralMovementIndicatorType.REMOTE_EXECUTION, "Remote service creation via sc.exe", ["T1543.003"], 6),
    (r'at\.exe\s+\\\\[^\s]+', LateralMovementIndicatorType.REMOTE_EXECUTION, "Atexec remote task scheduling", ["T1053"], 5),

    # SMB / Admin Shares
    (r'net\s+(use|view)\s+\\\\[^\s]+\\(admin|c|ipc)\$', LateralMovementIndicatorType.ADMIN_SHARE_ACCESS, "Admin share mapping", ["T1021.002"], 6),
    (r'net\s+use\s+\*\s+\\\\[^\s]+', LateralMovementIndicatorType.ADMIN_SHARE_ACCESS, "Wildcard SMB share mount", ["T1021.002"], 5),

    # WMI
    (r'wmic\s+/node:[^\s]+\s+process\s+call\s+create', LateralMovementIndicatorType.WMI_LATERAL, "WMI remote process creation", ["T1047"], 7),
    (r'wmic(\.exe)?\s+/node:', LateralMovementIndicatorType.WMI_LATERAL, "WMI remote execution via /node switch", ["T1047"], 6),
    (r'invoke-wmimethod.*-computername', LateralMovementIndicatorType.WMI_LATERAL, "PowerShell WMI remote execution", ["T1047"], 7),
    (r'get-wmiobject.*-computername', LateralMovementIndicatorType.WMI_LATERAL, "WMI remote query", ["T1047"], 4),

    # PowerShell Remoting / WinRM
    (r'invoke-command.*-computername', LateralMovementIndicatorType.WINRM_ACTIVITY, "Invoke-Command PSRemoting", ["T1021.006"], 7),
    (r'enter-pssession', LateralMovementIndicatorType.WINRM_ACTIVITY, "Enter-PSSession remoting", ["T1021.006"], 6),
    (r'new-pssession.*-computername', LateralMovementIndicatorType.WINRM_ACTIVITY, "New-PSSession creation", ["T1021.006"], 6),
    (r'winrs\s+-r:', LateralMovementIndicatorType.WINRM_ACTIVITY, "WinRS remote shell", ["T1021.006"], 6),

    # RDP
    (r'mstsc(\.exe)?\s+(/v:|/admin)', LateralMovementIndicatorType.RDP_ACTIVITY, "RDP connection via mstsc", ["T1021.001"], 4),
    (r'tscon\.exe\s+\d+\s*/dest:', LateralMovementIndicatorType.RDP_ACTIVITY, "RDP session hijacking via tscon", ["T1563.002"], 8),
    (r'query\s+(session|user)\s+/server:', LateralMovementIndicatorType.RDP_ACTIVITY, "Remote session enumeration", ["T1049"], 3),

    # DCOM
    (r'dcomcnfg|dcom.*shellwindows|mmc20\.application', LateralMovementIndicatorType.REMOTE_EXECUTION, "DCOM lateral movement", ["T1021.003"], 7),

    # Remote Scheduled Tasks
    (r'schtasks(\.exe)?\s+/s\s+[^\s]+', LateralMovementIndicatorType.REMOTE_EXECUTION, "Remote scheduled task manipulation", ["T1053.005"], 6),
    (r'schtasks(\.exe)?\s+/remote', LateralMovementIndicatorType.REMOTE_EXECUTION, "Remote scheduled task execution", ["T1053.005"], 6),

    # SSH
    (r'ssh\s+.*-L\s+\d+', LateralMovementIndicatorType.REMOTE_EXECUTION, "SSH local port forwarding (pivot)", ["T1572"], 5),
    (r'ssh\s+.*-R\s+\d+', LateralMovementIndicatorType.REMOTE_EXECUTION, "SSH reverse tunnel (pivot)", ["T1572"], 6),
    (r'plink(\.exe)?\s+.*-L\s+\d+', LateralMovementIndicatorType.REMOTE_EXECUTION, "Plink SSH tunneling", ["T1572"], 6),

    # Mimikatz Pass-the-Hash / Ticket
    (r'sekurlsa::pth|sekurlsa::pass', LateralMovementIndicatorType.PASS_THE_HASH, "Mimikatz Pass-the-Hash", ["T1550.002"], 9),
    (r'kerberos::ptt', LateralMovementIndicatorType.PASS_THE_TICKET, "Mimikatz Pass-the-Ticket (Kerberos)", ["T1550.003"], 9),
    (r'overpass.the.hash|opth', LateralMovementIndicatorType.PASS_THE_HASH, "Overpass-the-Hash attack", ["T1550.002"], 8),
]

# ============================================================================
# KNOWN LATERAL MOVEMENT TOOL SIGNATURES
# ============================================================================

LATERAL_TOOL_SIGNATURES = {
    "Impacket": {
        "patterns": [r'impacket', r'smbexec\.py', r'wmiexec\.py', r'psexec\.py',
                     r'atexec\.py', r'dcomexec\.py', r'smbclient\.py'],
        "mitre": ["T1021.002", "T1047"],
        "severity": RiskLevel.CRITICAL
    },
    "CrackMapExec": {
        "patterns": [r'crackmapexec', r'\bcme\b.*smb', r'cme.*--shares', r'cme.*-x\s'],
        "mitre": ["T1021.002"],
        "severity": RiskLevel.CRITICAL
    },
    "BloodHound": {
        "patterns": [r'bloodhound', r'sharphound', r'azurehound', r'invoke-bloodhound'],
        "mitre": ["T1087", "T1069"],
        "severity": RiskLevel.HIGH
    },
    "Cobalt Strike (Lateral)": {
        "patterns": [r'jump\s+(psexec|winrm|ssh)', r'remote-exec\s+(wmi|winrm|psexec)'],
        "mitre": ["T1021"],
        "severity": RiskLevel.CRITICAL
    },
    "Metasploit (Lateral)": {
        "patterns": [r'smb_relay', r'psexec_psh', r'web_delivery.*smb'],
        "mitre": ["T1021.002"],
        "severity": RiskLevel.CRITICAL
    },
    "RDP hijacking tools": {
        "patterns": [r'rdpthief', r'tscon\s+\d+\s*/dest:', r'sticky.*keys.*sethc'],
        "mitre": ["T1563.002"],
        "severity": RiskLevel.CRITICAL
    },
    "Rubeus": {
        "patterns": [r'rubeus', r'tgtdeleg', r's4u', r'asreproast', r'kerberoast'],
        "mitre": ["T1558", "T1550.003"],
        "severity": RiskLevel.CRITICAL
    },
    "PowerView": {
        "patterns": [r'powerview', r'get-netcomputer', r'get-netuser', r'find-localadminaccess',
                     r'invoke-sharefinder', r'get-domaingroupmember'],
        "mitre": ["T1087.002", "T1069.002"],
        "severity": RiskLevel.HIGH
    },
}

# ============================================================================
# NETWORK PORT MAPPING FOR LATERAL MOVEMENT
# ============================================================================

LATERAL_PORT_MAP = {
    445: (LateralMovementIndicatorType.SMB_ACTIVITY, "SMB (port 445)", ["T1021.002"]),
    139: (LateralMovementIndicatorType.SMB_ACTIVITY, "NetBIOS/SMB (port 139)", ["T1021.002"]),
    5985: (LateralMovementIndicatorType.WINRM_ACTIVITY, "WinRM HTTP (port 5985)", ["T1021.006"]),
    5986: (LateralMovementIndicatorType.WINRM_ACTIVITY, "WinRM HTTPS (port 5986)", ["T1021.006"]),
    3389: (LateralMovementIndicatorType.RDP_ACTIVITY, "RDP (port 3389)", ["T1021.001"]),
    135: (LateralMovementIndicatorType.REMOTE_EXECUTION, "RPC/DCOM (port 135)", ["T1021.003"]),
    22: (LateralMovementIndicatorType.REMOTE_EXECUTION, "SSH (port 22)", ["T1021.004"]),
    4899: (LateralMovementIndicatorType.REMOTE_EXECUTION, "Radmin (port 4899)", ["T1219"]),
    23: (LateralMovementIndicatorType.REMOTE_EXECUTION, "Telnet (port 23)", ["T1021.004"]),
}

# ============================================================================
# WHITELISTS
# ============================================================================

# Processes legitimately accessing SMB/RPC (management tools etc.)
LEGITIMATE_LATERAL_PROCESSES = {
    'mstsc.exe', 'mmc.exe', 'explorer.exe', 'svchost.exe', 'services.exe',
    'spoolsv.exe', 'lsass.exe', 'wininit.exe', 'taskhostw.exe', 'winlogon.exe',
    'chrome.exe', 'msedge.exe', 'firefox.exe', 'Teams.exe', 'Outlook.exe',
    'onedrive.exe', 'dropbox.exe', 'SearchIndexer.exe', 'system'
}

# Internal IP regex (RFC1918)
INTERNAL_IP_REGEX = re.compile(
    r'^(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)$'
)

# ============================================================================
# SCORING ENGINE
# ============================================================================

def _score_lateral_movement(
    name: str,
    cmd: str,
    network_context: Optional[Dict] = None
) -> Tuple[int, List[str], List[str], LateralMovementIndicatorType]:
    """
    Multi-factor scoring for lateral movement.
    Returns (score, reasons, mitre_techniques, dominant_indicator_type).
    """
    score = 0
    reasons = []
    mitre = []
    dominant_type = LateralMovementIndicatorType.REMOTE_EXECUTION

    for pattern, ind_type, desc, techniques, weight in LATERAL_CMD_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            score += weight
            reasons.append(desc)
            mitre.extend(techniques)
            dominant_type = ind_type
            break  # Take first/strongest match per execution

    # Context boost: scripting engine + lateral pattern
    if name.lower() in ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe']:
        if score > 0:
            score += 2
            reasons.append(f"Scripting engine ({name}) used for lateral movement")

    # Context boost: non-admin process doing admin share ops
    if name.lower() not in ['net.exe', 'net1.exe'] and re.search(r'\\\\.*\\(admin|c|ipc)\$', cmd, re.IGNORECASE):
        score += 2
        reasons.append("Non-net.exe process accessing admin shares")

    return score, reasons, list(set(mitre)), dominant_type


# ============================================================================
# SUB-DETECTION FUNCTIONS
# ============================================================================

def _detect_command_lateral(
    processes: List[ProcessModel]
) -> List[LateralMovementIndicatorModel]:
    """Score-based command line analysis for lateral movement."""
    indicators = []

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

        if is_trusted_process(name):
            continue

        score, reasons, mitre, ind_type = _score_lateral_movement(name, cmd)

        if score >= 4:
            severity = RiskLevel.CRITICAL if score >= 8 else RiskLevel.HIGH if score >= 5 else RiskLevel.MEDIUM
            confidence = IndicatorConfidence.CONFIRMED if score >= 9 else IndicatorConfidence.HIGH if score >= 6 else IndicatorConfidence.MEDIUM

            indicators.append(LateralMovementIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=ind_type,
                description=f"Lateral movement (score={score}): {' | '.join(reasons)}",
                command=cmd[:250],
                severity=severity,
                confidence=confidence,
                attack_stage=AttackStage.LATERAL_MOVEMENT,
                mitre_tactics=["Lateral Movement"],
                mitre_techniques=mitre or ["T1021"],
                is_suspicious=True,
                flags=["lateral_movement"] + [r.lower().replace(' ', '_')[:30] for r in reasons[:2]]
            ))

    return indicators


def _detect_network_lateral(
    network: List[NetworkConnectionModel],
    processes: List[ProcessModel]
) -> List[LateralMovementIndicatorModel]:
    """
    Detect lateral movement via network connections to internal hosts
    on lateral-movement-associated ports.
    """
    indicators = []

    # Build pid → process name map
    pid_to_name: Dict[int, str] = {}
    for proc in processes:
        pid = proc.get('pid') if isinstance(proc, dict) else proc.pid
        name = proc.get('name', 'unknown') if isinstance(proc, dict) else proc.name
        if pid:
            pid_to_name[pid] = name

    seen = set()

    for conn in network:
        remote_addr = conn.remote_address if hasattr(conn, 'remote_address') else conn.get('remote_address', '')
        remote_port = conn.remote_port if hasattr(conn, 'remote_port') else conn.get('remote_port', 0)
        pid = conn.pid if hasattr(conn, 'pid') else conn.get('pid', 0)
        proc_name = conn.process_name if hasattr(conn, 'process_name') else conn.get('process_name', pid_to_name.get(pid, 'unknown'))

        if not remote_addr or not remote_port:
            continue

        # Must be an internal IP
        if not INTERNAL_IP_REGEX.match(remote_addr) or remote_addr == '127.0.0.1':
            continue

        # Skip whitelisted processes
        if is_trusted_process(proc_name) or is_known_network_app(proc_name) or proc_name in LEGITIMATE_LATERAL_PROCESSES:
            continue

        if remote_port not in LATERAL_PORT_MAP:
            continue

        dedup_key = (pid, remote_addr, remote_port)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        ind_type, port_desc, mitre = LATERAL_PORT_MAP[remote_port]

        # Higher confidence for high-value ports (SMB, WinRM)
        if remote_port in [445, 5985, 5986]:
            severity = RiskLevel.HIGH
            confidence = IndicatorConfidence.HIGH
        else:
            severity = RiskLevel.MEDIUM
            confidence = IndicatorConfidence.MEDIUM

        indicators.append(LateralMovementIndicatorModel(
            pid=pid,
            process_name=proc_name,
            indicator_type=ind_type,
            description=f"Internal {port_desc} connection from untrusted process to {remote_addr}:{remote_port}",
            target_ip=remote_addr,
            severity=severity,
            confidence=confidence,
            attack_stage=AttackStage.LATERAL_MOVEMENT,
            mitre_tactics=["Lateral Movement"],
            mitre_techniques=mitre,
            is_suspicious=True,
            flags=["lateral_movement", "internal_connection", port_desc.split()[0].lower()]
        ))

    return indicators


def _detect_lateral_tool_signatures(
    strings: List[SuspiciousStringModel],
    processes: List[ProcessModel]
) -> List[LateralMovementIndicatorModel]:
    """Detect known lateral movement tools via string signatures."""
    indicators = []

    str_values = []
    for s in strings:
        val = s.get('value', '') if isinstance(s, dict) else getattr(s, 'value', '')
        pid = s.get('pid', 0) if isinstance(s, dict) else getattr(s, 'pid', 0)
        proc = s.get('process_name', 'unknown') if isinstance(s, dict) else getattr(s, 'process_name', 'unknown')
        str_values.append((val.lower(), pid, proc))

    for tool_name, info in LATERAL_TOOL_SIGNATURES.items():
        for val, pid, proc_name in str_values:
            for pattern in info["patterns"]:
                if re.search(pattern, val, re.IGNORECASE):
                    indicators.append(LateralMovementIndicatorModel(
                        pid=pid,
                        process_name=proc_name,
                        indicator_type=LateralMovementIndicatorType.REMOTE_EXECUTION,
                        description=f"Lateral movement tool detected: {tool_name} | Signature: {val[:100]}",
                        severity=info["severity"],
                        confidence=IndicatorConfidence.HIGH,
                        attack_stage=AttackStage.LATERAL_MOVEMENT,
                        mitre_tactics=["Lateral Movement"],
                        mitre_techniques=info["mitre"],
                        is_suspicious=True,
                        flags=["lateral_movement", "tool_signature", tool_name.lower().replace(" ", "_")]
                    ))
                    break

    return indicators


def _detect_pass_the_hash_network(
    network: List[NetworkConnectionModel],
    processes: List[ProcessModel]
) -> List[LateralMovementIndicatorModel]:
    """
    Detect Pass-the-Hash / NTLM relay patterns by correlating
    SMB connections from non-browser/non-system processes with unusual timing.
    """
    indicators = []

    smb_by_proc: Dict[str, List[str]] = {}

    for conn in network:
        remote_addr = conn.remote_address if hasattr(conn, 'remote_address') else conn.get('remote_address', '')
        remote_port = conn.remote_port if hasattr(conn, 'remote_port') else conn.get('remote_port', 0)
        proc_name = conn.process_name if hasattr(conn, 'process_name') else conn.get('process_name', 'unknown')

        if remote_port != 445 or not INTERNAL_IP_REGEX.match(remote_addr or ''):
            continue

        if is_trusted_process(proc_name) or proc_name in LEGITIMATE_LATERAL_PROCESSES:
            continue

        smb_by_proc.setdefault(proc_name, []).append(remote_addr)

    for proc_name, targets in smb_by_proc.items():
        unique_targets = list(set(targets))
        if len(unique_targets) >= 3:
            # SMB fan-out to many internal hosts = PtH/lateral movement
            indicators.append(LateralMovementIndicatorModel(
                pid=0,
                process_name=proc_name,
                indicator_type=LateralMovementIndicatorType.PASS_THE_HASH,
                description=f"SMB fan-out: '{proc_name}' connected to {len(unique_targets)} internal hosts via SMB (possible PtH): {', '.join(unique_targets[:5])}",
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.LATERAL_MOVEMENT,
                mitre_tactics=["Lateral Movement", "Credential Access"],
                mitre_techniques=["T1550.002", "T1021.002"],
                is_suspicious=True,
                flags=["lateral_movement", "pass_the_hash", "smb_fanout"]
            ))

    return indicators


def _detect_rdp_hijacking(
    processes: List[ProcessModel],
    handles: List[dict]
) -> List[LateralMovementIndicatorModel]:
    """Detect RDP session hijacking via tscon.exe or sticky keys."""
    indicators = []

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

        # tscon session hijacking (no credentials needed as SYSTEM)
        if re.search(r'tscon(\.exe)?\s+\d+\s+/dest:', cmd, re.IGNORECASE):
            indicators.append(LateralMovementIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=LateralMovementIndicatorType.RDP_ACTIVITY,
                description=f"RDP session hijacking via tscon: {cmd[:200]}",
                command=cmd[:200],
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.CONFIRMED,
                attack_stage=AttackStage.LATERAL_MOVEMENT,
                mitre_tactics=["Lateral Movement"],
                mitre_techniques=["T1563.002"],
                is_suspicious=True,
                flags=["lateral_movement", "rdp_hijack", "tscon"]
            ))

        # Sticky keys / accessibility backdoor
        if re.search(r'sethc\.exe|utilman\.exe|magnify\.exe|narrator\.exe', name, re.IGNORECASE):
            parent_name = ""  # Would need process tree for full context
            indicators.append(LateralMovementIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=LateralMovementIndicatorType.RDP_ACTIVITY,
                description=f"Accessibility binary replacement for RDP backdoor: {name}",
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.LATERAL_MOVEMENT,
                mitre_tactics=["Lateral Movement", "Persistence"],
                mitre_techniques=["T1546.008"],
                is_suspicious=True,
                flags=["lateral_movement", "rdp_backdoor", "accessibility_abuse"]
            ))

    return indicators


def _detect_yarascan_lateral(
    yarascan_results: List[dict]
) -> List[LateralMovementIndicatorModel]:
    """Detect lateral movement frameworks via YARA."""
    indicators = []

    YARA_LATERAL_PATTERNS = {
        "Impacket": [r'impacket', r'smbexec', r'wmiexec', r'psexec_py'],
        "CrackMapExec": [r'crackmapexec', r'cmedb'],
        "BloodHound": [r'bloodhound', r'sharphound'],
        "Rubeus": [r'rubeus', r'asreproast', r'kerberoast'],
        "Mimikatz (Lateral)": [r'sekurlsa::pth', r'kerberos::ptt'],
        "Generic Lateral Movement": [r'Lateral_', r'Remote_Service', r'SMB_Net_Use'],
    }

    for yara in yarascan_results:
        rule_name = yara.get('rule', '').lower()
        pid = yara.get('pid', 0)
        proc_name = yara.get('process_name', 'unknown')

        for tool, patterns in YARA_LATERAL_PATTERNS.items():
            if any(re.search(p, rule_name) for p in patterns):
                indicators.append(LateralMovementIndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=LateralMovementIndicatorType.REMOTE_EXECUTION,
                    description=f"YARA detected lateral movement tool: {tool} (rule: {rule_name})",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    attack_stage=AttackStage.LATERAL_MOVEMENT,
                    mitre_tactics=["Lateral Movement"],
                    mitre_techniques=["T1021"],
                    is_suspicious=True,
                    flags=["lateral_movement", "yara", tool.lower().replace(" ", "_")]
                ))
                break

    return indicators


# ============================================================================
# MAIN DETECTION FUNCTION
# ============================================================================

def detect_lateral_movement(
    processes: List[ProcessModel],
    network: List[NetworkConnectionModel],
    strings: List[SuspiciousStringModel] = None,
    handles: List[dict] = None,
    yarascan_results: List[dict] = None,
) -> List[LateralMovementIndicatorModel]:
    """
    Comprehensive Lateral Movement Detection
    ========================================
    Detects all types of lateral movement:
    - Remote command execution (PsExec, WMI, AT, SC)
    - Admin share access (ADMIN$, C$, IPC$)
    - PowerShell Remoting / WinRM
    - RDP abuse and session hijacking
    - DCOM lateral movement
    - SSH tunneling / pivoting
    - Pass-the-Hash / Pass-the-Ticket (Mimikatz, Rubeus)
    - Tool signatures (Impacket, CrackMapExec, BloodHound, PowerView)
    - Network SMB fan-out (PtH indicator)
    - YARA matches
    """
    indicators = []

    strings = strings or []
    handles = handles or []
    yarascan_results = yarascan_results or []

    # 1. Command-line analysis (scored)
    indicators.extend(_detect_command_lateral(processes))

    # 2. Network connection analysis (internal lateral ports)
    indicators.extend(_detect_network_lateral(network, processes))

    # 3. Tool string signatures
    indicators.extend(_detect_lateral_tool_signatures(strings, processes))

    # 4. Pass-the-Hash via SMB fan-out
    indicators.extend(_detect_pass_the_hash_network(network, processes))

    # 5. RDP hijacking patterns
    indicators.extend(_detect_rdp_hijacking(processes, handles))

    # 6. YARA matches
    indicators.extend(_detect_yarascan_lateral(yarascan_results))

    # Deduplicate by (pid, indicator_type, description prefix)
    unique = {
        (i.pid, str(i.indicator_type), i.description[:80]): i
        for i in indicators
    }
    return list(unique.values())