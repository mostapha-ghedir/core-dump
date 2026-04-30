# backend/forensics_engine/detectors/exfiltration_detector.py
"""
Advanced Exfiltration Detector - Professional Version
======================================================
Comprehensive detection for all data exfiltration attack patterns.

Detection Techniques:
1. Data Staging (7z/RAR/ZIP with passwords, tar, robocopy to staging dirs)
2. Transfer Tools Abuse (bitsadmin, certutil, curl, wget, scp, ftp, nc)
3. DNS Exfiltration (tunneling via nslookup, dns queries carrying data)
4. Web-based Exfiltration (HTTP POST, multipart upload, Pastebin-like)
5. Cloud Storage Abuse (rclone, aws s3, gdrive, mega)
6. Email Exfiltration (Outlook, SMTP direct send)
7. Network Volume Analysis (large outbound to external IPs)
8. Steganography & Encoding (base64 piped to external, certutil encode)
9. Named Pipe / Memory-based Exfil (fileless transfer)
10. YARA + String signature detection (exfil frameworks, tools)
"""

import re
import math
from typing import List, Dict, Any, Set, Optional, Tuple
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, NetworkConnectionModel, SuspiciousStringModel,
    EntropyRegionModel, HandleModel, DLLModel,
    ExfiltrationIndicatorModel, ExfiltrationIndicatorType,
    RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    is_known_network_app
)


# ============================================================================
# DATA STAGING PATTERNS
# ============================================================================

STAGING_CMD_PATTERNS = [
    # Archiving with password (strong exfil indicator)
    (r'7z(\.exe)?\s+a\s+.*-p\S+', ExfiltrationIndicatorType.DATA_STAGING, "7-Zip password-protected archive", ["T1560.001"], 7),
    (r'rar(\.exe)?\s+a\s+.*-p\S+', ExfiltrationIndicatorType.DATA_STAGING, "RAR password-protected archive", ["T1560.001"], 7),
    (r'winrar(\.exe)?.*a.*-p\S+', ExfiltrationIndicatorType.DATA_STAGING, "WinRAR password archive", ["T1560.001"], 7),
    (r'zip(\.exe)?\s+.*-e\s+', ExfiltrationIndicatorType.DATA_STAGING, "Encrypted ZIP archive", ["T1560.001"], 6),

    # Archiving without password (lower confidence, needs context)
    (r'7z(\.exe)?\s+a\s+', ExfiltrationIndicatorType.DATA_STAGING, "7-Zip archiving (no password)", ["T1560.001"], 3),
    (r'tar\s+.*-(c|czf|cjf)\s+', ExfiltrationIndicatorType.DATA_STAGING, "Tar archiving", ["T1560.001"], 3),

    # Staging to suspicious locations
    (r'(xcopy|robocopy)\s+.*\s+(temp|tmp|appdata|public|programdata)', ExfiltrationIndicatorType.DATA_STAGING, "Mass copy to staging directory", ["T1074.001"], 5),
    (r'copy\s+.*\\\$', ExfiltrationIndicatorType.DATA_STAGING, "Copy to admin share (staging)", ["T1074.001"], 5),
]

# ============================================================================
# TRANSFER TOOL PATTERNS
# ============================================================================

TRANSFER_CMD_PATTERNS = [
    # BITSAdmin (LOLBin upload)
    (r'bitsadmin(\.exe)?\s+.*/transfer\s+.*\s+/upload', ExfiltrationIndicatorType.DATA_TRANSFER, "BITSAdmin upload", ["T1197"], 7),
    (r'bitsadmin(\.exe)?\s+.*/addfile.*http', ExfiltrationIndicatorType.DATA_TRANSFER, "BITSAdmin HTTP job", ["T1197"], 6),
    (r'start-bitstransfer.*-transfertype\s+upload', ExfiltrationIndicatorType.DATA_TRANSFER, "PowerShell BITS upload", ["T1197"], 7),

    # Certutil (LOLBin encode/upload)
    (r'certutil(\.exe)?\s+.*-encode\s+', ExfiltrationIndicatorType.DATA_STAGING, "Certutil base64 encoding for exfil", ["T1132.001"], 6),
    (r'certutil(\.exe)?\s+.*-urlcache.*-split.*http', ExfiltrationIndicatorType.DATA_TRANSFER, "Certutil HTTP download/upload", ["T1105"], 5),

    # Curl upload
    (r'curl(\.exe)?\s+.*((-T|--upload-file|-d|--data|--form|-F)\s+)', ExfiltrationIndicatorType.DATA_TRANSFER, "Curl file upload/POST", ["T1048.003"], 7),
    (r'curl(\.exe)?\s+.*https?://(?!microsoft|windows|update|symantec|malwarebytes)', ExfiltrationIndicatorType.DATA_TRANSFER, "Curl outbound to external URL", ["T1048.003"], 4),

    # Wget upload
    (r'wget(\.exe)?\s+.*(--post-file|--post-data)\s+', ExfiltrationIndicatorType.DATA_TRANSFER, "Wget POST upload", ["T1048.003"], 7),

    # SCP / SFTP
    (r'scp(\.exe)?\s+.*@.*:', ExfiltrationIndicatorType.DATA_TRANSFER, "SCP file transfer", ["T1048.002"], 6),
    (r'sftp(\.exe)?\s+.*@', ExfiltrationIndicatorType.DATA_TRANSFER, "SFTP file transfer", ["T1048.002"], 6),

    # FTP
    (r'ftp(\.exe)?\s+-s:', ExfiltrationIndicatorType.DATA_TRANSFER, "FTP script execution", ["T1048.003"], 6),
    (r'ftp(\.exe)?\s+.*-n.*open\s+\d', ExfiltrationIndicatorType.DATA_TRANSFER, "FTP automated login", ["T1048.003"], 5),

    # Netcat / ncat
    (r'nc(\.exe|at\.exe)?\s+.*-[wl]*\s+\d+.*<', ExfiltrationIndicatorType.DATA_TRANSFER, "Netcat file redirect exfil", ["T1048"], 8),
    (r'nc\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+\d+\s+<\s+', ExfiltrationIndicatorType.DATA_TRANSFER, "Netcat raw exfiltration", ["T1048"], 8),

    # PowerShell web client upload
    (r'invoke-webrequest.*-method\s+(post|put)', ExfiltrationIndicatorType.DATA_TRANSFER, "PowerShell HTTP upload", ["T1048.003"], 7),
    (r'\[system\.net\.webclient\].*uploadfile|uploadstring|uploaddata', ExfiltrationIndicatorType.DATA_TRANSFER, "WebClient upload method", ["T1048.003"], 7),
    (r'invoke-restmethod.*-body\s+', ExfiltrationIndicatorType.DATA_TRANSFER, "PowerShell REST API data send", ["T1048.003"], 6),

    # Rclone (cloud sync abuse)
    (r'rclone(\.exe)?\s+copy\s+', ExfiltrationIndicatorType.DATA_TRANSFER, "Rclone copy to cloud storage", ["T1567.002"], 8),
    (r'rclone(\.exe)?\s+sync\s+', ExfiltrationIndicatorType.DATA_TRANSFER, "Rclone sync to cloud storage", ["T1567.002"], 8),

    # AWS CLI
    (r'aws\s+s3\s+cp\s+.*s3://', ExfiltrationIndicatorType.DATA_TRANSFER, "AWS S3 upload", ["T1567"], 6),
    (r'aws\s+s3\s+sync\s+.*s3://', ExfiltrationIndicatorType.DATA_TRANSFER, "AWS S3 sync", ["T1567"], 6),
]

# ============================================================================
# DNS EXFILTRATION PATTERNS
# ============================================================================

DNS_EXFIL_PATTERNS = [
    (r'nslookup\s+[a-zA-Z0-9+/=]{20,}\.\S+', ExfiltrationIndicatorType.DNS_EXFILTRATION, "DNS query with encoded data (nslookup)", ["T1048.001"], 8),
    (r'resolve-dnsname\s+[a-zA-Z0-9+/=]{20,}', ExfiltrationIndicatorType.DNS_EXFILTRATION, "PowerShell DNS with encoded data", ["T1048.001"], 8),
    (r'iodine|dnscat|dns2tcp|dnstunnel', ExfiltrationIndicatorType.DNS_EXFILTRATION, "DNS tunneling tool signature", ["T1048.001"], 9),
    (r'dnscat2|dnscat\.exe', ExfiltrationIndicatorType.DNS_EXFILTRATION, "DNSCat2 C2/Exfil tool", ["T1048.001"], 9),
]

# ============================================================================
# EMAIL EXFILTRATION PATTERNS
# ============================================================================

EMAIL_EXFIL_PATTERNS = [
    (r'send-mailmessage.*-attachments?', ExfiltrationIndicatorType.DATA_TRANSFER, "PowerShell email with attachment", ["T1048"], 7),
    (r'outlook.*\.send.*attachment|createitem.*attachment.*send', ExfiltrationIndicatorType.DATA_TRANSFER, "Outlook COM object email exfil", ["T1114.002"], 8),
    (r'blat(\.exe)?\s+.*-to\s+', ExfiltrationIndicatorType.DATA_TRANSFER, "Blat SMTP email tool", ["T1048"], 7),
    (r'sendmail\s+-t\s+', ExfiltrationIndicatorType.DATA_TRANSFER, "Sendmail command-line exfil", ["T1048"], 6),
]

# ============================================================================
# ENCODING / STEGANOGRAPHY PATTERNS
# ============================================================================

ENCODING_PATTERNS = [
    (r'\[convert\]::tobase64string.*readallbytes', ExfiltrationIndicatorType.DATA_STAGING, "PowerShell base64 file encoding", ["T1132.001"], 6),
    (r'certutil\s+-encode', ExfiltrationIndicatorType.DATA_STAGING, "Certutil base64 encode for staging", ["T1132.001"], 6),
    (r'base64\s+-[ew]\s+.*>', ExfiltrationIndicatorType.DATA_STAGING, "Base64 encoding file for exfil", ["T1132.001"], 5),
    (r'openssl\s+enc\s+.*-out\s+', ExfiltrationIndicatorType.DATA_STAGING, "OpenSSL file encryption for exfil", ["T1560"], 6),
]

# ============================================================================
# KNOWN EXFIL TOOL SIGNATURES
# ============================================================================

EXFIL_TOOL_SIGNATURES = {
    "Rclone": {
        "patterns": [r'rclone', r'rclone\.conf', r'rclone\.exe'],
        "mitre": ["T1567.002"],
        "severity": RiskLevel.CRITICAL
    },
    "MEGASync (abused)": {
        "patterns": [r'megacmd', r'mega-put', r'mega-sync', r'megaupload\.py'],
        "mitre": ["T1567.002"],
        "severity": RiskLevel.HIGH
    },
    "DNSCat2": {
        "patterns": [r'dnscat2', r'dnscat\.rb', r'dnscat\.exe'],
        "mitre": ["T1048.001"],
        "severity": RiskLevel.CRITICAL
    },
    "Iodine (DNS Tunnel)": {
        "patterns": [r'\biodine\b', r'iodined'],
        "mitre": ["T1048.001"],
        "severity": RiskLevel.CRITICAL
    },
    "Powershell Empire (Exfil)": {
        "patterns": [r'invoke-exfil', r'out-compressed.*base64', r'send-email.*attachment'],
        "mitre": ["T1048"],
        "severity": RiskLevel.HIGH
    },
    "GoodSync / SyncThing (abused)": {
        "patterns": [r'goodsync.*sync', r'syncthing.*share'],
        "mitre": ["T1567"],
        "severity": RiskLevel.MEDIUM
    },
    "Exfiltrator-NG": {
        "patterns": [r'exfiltrator', r'exfil-ng'],
        "mitre": ["T1048"],
        "severity": RiskLevel.CRITICAL
    },
}

# ============================================================================
# NETWORK ANALYSIS THRESHOLDS
# ============================================================================

# External IP: not RFC1918 and not loopback
INTERNAL_IP_REGEX = re.compile(
    r'^(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|127\.\d+\.\d+\.\d+)$'
)

# Ports commonly used for exfiltration
SUSPICIOUS_EXFIL_PORTS = {
    21, 22, 25, 587, 465, 990,  # FTP, SSH, SMTP, SMTPS
    53,                          # DNS
    6667, 6697,                  # IRC (old C2/exfil)
    4444, 1337, 8888,            # Common RAT/exfil ports
}

# Processes legitimately allowed to upload data
LEGITIMATE_EXFIL_APPS = {
    'onedrive.exe', 'dropbox.exe', 'googledrivesync.exe', 'googledrive.exe',
    'backup.exe', 'robocopy.exe', 'xcopy.exe', 'msiexec.exe',
    'svchost.exe', 'wuauclt.exe', 'windowsupdate.exe',
    'teams.exe', 'outlook.exe', 'chrome.exe', 'msedge.exe', 'firefox.exe'
}

# Large volume thresholds (bytes)
LARGE_TRANSFER_THRESHOLD = 50 * 1024 * 1024  # 50 MB


# ============================================================================
# SCORING ENGINE
# ============================================================================

def _score_exfiltration(name: str, cmd: str) -> Tuple[int, List[str], List[str], ExfiltrationIndicatorType]:
    """
    Multi-factor scoring for exfiltration likelihood.
    Returns (score, reasons, mitre_techniques, dominant_indicator_type).
    """
    score = 0
    reasons = []
    mitre = []
    dominant_type = ExfiltrationIndicatorType.DATA_TRANSFER

    all_patterns = (
        STAGING_CMD_PATTERNS +
        TRANSFER_CMD_PATTERNS +
        DNS_EXFIL_PATTERNS +
        EMAIL_EXFIL_PATTERNS +
        ENCODING_PATTERNS
    )

    for pattern, ind_type, desc, techniques, weight in all_patterns:
        if re.search(pattern, cmd, re.IGNORECASE):
            score += weight
            reasons.append(desc)
            mitre.extend(techniques)
            dominant_type = ind_type

    # Boost: scripting engine + exfil pattern
    if name.lower() in ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe']:
        if score > 0:
            score += 2
            reasons.append(f"Scripting engine ({name}) used for exfiltration")

    return score, reasons, list(set(mitre)), dominant_type


# ============================================================================
# SUB-DETECTION FUNCTIONS
# ============================================================================

def _detect_command_exfiltration(
    processes: List[ProcessModel]
) -> List[ExfiltrationIndicatorModel]:
    """Score-based command line analysis for exfiltration."""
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

        if is_trusted_process(name) or name.lower() in LEGITIMATE_EXFIL_APPS:
            continue

        score, reasons, mitre, ind_type = _score_exfiltration(name, cmd)

        if score >= 4:
            severity = RiskLevel.CRITICAL if score >= 9 else RiskLevel.HIGH if score >= 6 else RiskLevel.MEDIUM
            confidence = IndicatorConfidence.CONFIRMED if score >= 9 else IndicatorConfidence.HIGH if score >= 6 else IndicatorConfidence.MEDIUM

            indicators.append(ExfiltrationIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=ind_type,
                description=f"Exfiltration indicators (score={score}): {' | '.join(reasons)}",
                command=cmd[:250],
                severity=severity,
                confidence=confidence,
                attack_stage=AttackStage.EXFILTRATION,
                mitre_tactics=["Exfiltration"],
                mitre_techniques=mitre or ["T1048"],
                is_suspicious=True,
                flags=["exfiltration"] + [r.lower().replace(' ', '_')[:30] for r in reasons[:2]]
            ))

    return indicators


def _detect_network_exfiltration(
    network: List[NetworkConnectionModel],
    processes: List[ProcessModel]
) -> List[ExfiltrationIndicatorModel]:
    """
    Detect large outbound transfers and suspicious outbound connections
    to external IPs on exfiltration-related ports.
    """
    indicators = []
    pid_to_name: Dict[int, str] = {}
    for proc in processes:
        pid = proc.get('pid') if isinstance(proc, dict) else proc.pid
        name = proc.get('name', 'unknown') if isinstance(proc, dict) else proc.name
        if pid:
            pid_to_name[pid] = name

    # Track bytes sent per process to external hosts
    proc_bytes: Dict[str, int] = {}

    for conn in network:
        remote_addr = conn.remote_address if hasattr(conn, 'remote_address') else conn.get('remote_address', '')
        remote_port = conn.remote_port if hasattr(conn, 'remote_port') else conn.get('remote_port', 0)
        pid = conn.pid if hasattr(conn, 'pid') else conn.get('pid', 0)
        proc_name = conn.process_name if hasattr(conn, 'process_name') else conn.get('process_name', pid_to_name.get(pid, 'unknown'))
        bytes_sent = conn.bytes_sent if hasattr(conn, 'bytes_sent') else conn.get('bytes_sent', 0) or 0

        if not remote_addr:
            continue

        # Only flag external IPs
        if INTERNAL_IP_REGEX.match(remote_addr):
            continue

        if is_trusted_process(proc_name) or is_known_network_app(proc_name) or proc_name.lower() in LEGITIMATE_EXFIL_APPS:
            continue

        # Track large outbound bytes
        if bytes_sent > 0:
            proc_bytes[proc_name] = proc_bytes.get(proc_name, 0) + bytes_sent

        # Suspicious port detection
        if remote_port in SUSPICIOUS_EXFIL_PORTS:
            indicators.append(ExfiltrationIndicatorModel(
                pid=pid,
                process_name=proc_name,
                indicator_type=ExfiltrationIndicatorType.DATA_TRANSFER,
                description=f"Outbound connection to external {remote_addr}:{remote_port} (suspicious exfil port)",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                attack_stage=AttackStage.EXFILTRATION,
                mitre_tactics=["Exfiltration"],
                mitre_techniques=["T1048"],
                is_suspicious=True,
                flags=["exfiltration", "suspicious_port", f"port_{remote_port}"]
            ))

    # Flag processes with large outbound volumes
    for proc_name, total_bytes in proc_bytes.items():
        if total_bytes >= LARGE_TRANSFER_THRESHOLD:
            mb = total_bytes // (1024 * 1024)
            indicators.append(ExfiltrationIndicatorModel(
                pid=0,
                process_name=proc_name,
                indicator_type=ExfiltrationIndicatorType.DATA_TRANSFER,
                description=f"Large outbound transfer: '{proc_name}' sent {mb} MB to external hosts",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                attack_stage=AttackStage.EXFILTRATION,
                mitre_tactics=["Exfiltration"],
                mitre_techniques=["T1048"],
                is_suspicious=True,
                flags=["exfiltration", "large_transfer", f"{mb}mb"]
            ))

    return indicators


def _detect_exfil_tool_signatures(
    strings: List[SuspiciousStringModel],
    processes: List[ProcessModel]
) -> List[ExfiltrationIndicatorModel]:
    """Detect known exfiltration tools via string signatures."""
    indicators = []

    str_values = []
    for s in strings:
        val = s.get('value', '') if isinstance(s, dict) else getattr(s, 'value', '')
        pid = s.get('pid', 0) if isinstance(s, dict) else getattr(s, 'pid', 0)
        proc = s.get('process_name', 'unknown') if isinstance(s, dict) else getattr(s, 'process_name', 'unknown')
        str_values.append((val, pid, proc))

    for tool_name, info in EXFIL_TOOL_SIGNATURES.items():
        for val, pid, proc_name in str_values:
            for pattern in info["patterns"]:
                if re.search(pattern, val, re.IGNORECASE):
                    indicators.append(ExfiltrationIndicatorModel(
                        pid=pid,
                        process_name=proc_name,
                        indicator_type=ExfiltrationIndicatorType.DATA_TRANSFER,
                        description=f"Exfiltration tool detected: {tool_name} | Signature: {val[:100]}",
                        severity=info["severity"],
                        confidence=IndicatorConfidence.HIGH,
                        attack_stage=AttackStage.EXFILTRATION,
                        mitre_tactics=["Exfiltration"],
                        mitre_techniques=info["mitre"],
                        is_suspicious=True,
                        flags=["exfiltration", "tool_signature", tool_name.lower().replace(" ", "_")]
                    ))
                    break

    return indicators


def _detect_dns_exfiltration_network(
    network: List[NetworkConnectionModel],
    processes: List[ProcessModel]
) -> List[ExfiltrationIndicatorModel]:
    """
    Detect DNS-based exfiltration by identifying untrusted processes
    making high volumes of DNS queries to external resolvers.
    """
    indicators = []
    pid_to_name: Dict[int, str] = {}
    for proc in processes:
        pid = proc.get('pid') if isinstance(proc, dict) else proc.pid
        name = proc.get('name', 'unknown') if isinstance(proc, dict) else proc.name
        if pid:
            pid_to_name[pid] = name

    dns_queries_by_proc: Dict[str, int] = {}

    for conn in network:
        remote_port = conn.remote_port if hasattr(conn, 'remote_port') else conn.get('remote_port', 0)
        pid = conn.pid if hasattr(conn, 'pid') else conn.get('pid', 0)
        proc_name = conn.process_name if hasattr(conn, 'process_name') else conn.get('process_name', pid_to_name.get(pid, 'unknown'))

        if remote_port != 53:
            continue

        if is_trusted_process(proc_name) or proc_name.lower() in LEGITIMATE_EXFIL_APPS:
            continue

        dns_queries_by_proc[proc_name] = dns_queries_by_proc.get(proc_name, 0) + 1

    for proc_name, count in dns_queries_by_proc.items():
        if count >= 20:  # 20+ DNS queries from untrusted process
            indicators.append(ExfiltrationIndicatorModel(
                pid=0,
                process_name=proc_name,
                indicator_type=ExfiltrationIndicatorType.DNS_EXFILTRATION,
                description=f"Potential DNS exfiltration: '{proc_name}' made {count} DNS queries to external resolvers",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                attack_stage=AttackStage.EXFILTRATION,
                mitre_tactics=["Exfiltration", "Command and Control"],
                mitre_techniques=["T1048.001", "T1071.004"],
                is_suspicious=True,
                flags=["exfiltration", "dns_tunnel", f"{count}_queries"]
            ))

    return indicators


def _detect_handle_based_staging(
    handles: List[dict],
    processes: List[ProcessModel]
) -> List[ExfiltrationIndicatorModel]:
    """Detect mass document access patterns indicative of data staging."""
    indicators = []
    pid_to_name: Dict[int, str] = {}
    for proc in processes:
        pid = proc.get('pid') if isinstance(proc, dict) else proc.pid
        name = proc.get('name', 'unknown') if isinstance(proc, dict) else proc.name
        if pid:
            pid_to_name[pid] = name

    doc_access: Dict[int, Dict] = {}

    for handle in handles:
        if handle.get('type') != 'File':
            continue

        pid = handle.get('pid', 0)
        fname = str(handle.get('name', '')).lower()
        proc_name = pid_to_name.get(pid, 'unknown')

        if is_trusted_process(proc_name) or proc_name.lower() in LEGITIMATE_EXFIL_APPS:
            continue

        if pid not in doc_access:
            doc_access[pid] = {'count': 0, 'proc': proc_name}

        DATA_EXTENSIONS = ['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
                           '.pdf', '.csv', '.sql', '.db', '.mdb', '.accdb',
                           '.json', '.xml', '.txt', '.eml', '.pst', '.msg']

        if any(fname.endswith(ext) for ext in DATA_EXTENSIONS):
            doc_access[pid]['count'] += 1

    for pid, info in doc_access.items():
        if info['count'] >= 30:
            indicators.append(ExfiltrationIndicatorModel(
                pid=pid,
                process_name=info['proc'],
                indicator_type=ExfiltrationIndicatorType.DATA_STAGING,
                description=f"Mass document access: '{info['proc']}' opened {info['count']} data files - possible staging",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                attack_stage=AttackStage.EXFILTRATION,
                mitre_tactics=["Collection", "Exfiltration"],
                mitre_techniques=["T1074.001", "T1213"],
                is_suspicious=True,
                flags=["exfiltration", "data_staging", "mass_file_access"]
            ))

    return indicators


def _detect_yarascan_exfil(
    yarascan_results: List[dict]
) -> List[ExfiltrationIndicatorModel]:
    """Detect exfiltration frameworks via YARA matches."""
    indicators = []

    YARA_EXFIL_PATTERNS = {
        "Rclone": [r'rclone'],
        "DNSCat2": [r'dnscat'],
        "Iodine": [r'\biodine\b'],
        "Exfiltrator-NG": [r'exfiltrator'],
        "PowerShell Exfil": [r'invoke-exfil', r'send-mailmessage.*attach'],
        "Generic Exfiltration": [r'Exfil_', r'Data_Theft', r'Steal_'],
    }

    for yara in yarascan_results:
        rule_name = yara.get('rule', '').lower()
        pid = yara.get('pid', 0)
        proc_name = yara.get('process_name', 'unknown')

        for tool, patterns in YARA_EXFIL_PATTERNS.items():
            if any(re.search(p, rule_name) for p in patterns):
                indicators.append(ExfiltrationIndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=ExfiltrationIndicatorType.DATA_TRANSFER,
                    description=f"YARA detected exfiltration tool: {tool} (rule: {rule_name})",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    attack_stage=AttackStage.EXFILTRATION,
                    mitre_tactics=["Exfiltration"],
                    mitre_techniques=["T1048"],
                    is_suspicious=True,
                    flags=["exfiltration", "yara", tool.lower().replace(" ", "_")]
                ))
                break

    return indicators


# ============================================================================
# MAIN DETECTION FUNCTION
# ============================================================================

def detect_exfiltration(
    processes: List[ProcessModel],
    network: List[NetworkConnectionModel] = None,
    strings: List[SuspiciousStringModel] = None,
    handles: List[dict] = None,
    yarascan_results: List[dict] = None,
) -> List[ExfiltrationIndicatorModel]:
    """
    Comprehensive Exfiltration Detection
    =====================================
    Detects all types of data exfiltration:
    - Data staging via archiving tools (7z, RAR, ZIP with passwords)
    - Transfer tools (bitsadmin, certutil, curl, wget, SCP, FTP, NC)
    - DNS tunneling (dnscat2, iodine, encoded queries)
    - Email exfiltration (Outlook COM, PowerShell Send-MailMessage)
    - Cloud storage abuse (rclone, AWS S3, MEGA)
    - Large outbound network transfers to external hosts
    - Mass document access (data staging)
    - Encoding patterns (base64 file encoding for exfil)
    - Tool signatures (Rclone, DNSCat2, Exfiltrator-NG, etc.)
    - YARA rule matches
    """
    indicators = []

    network = network or []
    strings = strings or []
    handles = handles or []
    yarascan_results = yarascan_results or []

    # 1. Command-line analysis (scored multi-pattern)
    indicators.extend(_detect_command_exfiltration(processes))

    # 2. Network volume and port analysis
    indicators.extend(_detect_network_exfiltration(network, processes))

    # 3. Tool string signatures
    indicators.extend(_detect_exfil_tool_signatures(strings, processes))

    # 4. DNS exfiltration (network-level)
    indicators.extend(_detect_dns_exfiltration_network(network, processes))

    # 5. Mass document access via file handles
    indicators.extend(_detect_handle_based_staging(handles, processes))

    # 6. YARA matches
    indicators.extend(_detect_yarascan_exfil(yarascan_results))

    # Deduplicate
    unique = {
        (i.pid, str(i.indicator_type), i.description[:80]): i
        for i in indicators
    }
    return list(unique.values())