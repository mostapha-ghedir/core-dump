# Detector.py - Advanced Malware & Threat Detection Engine
import re
import logging
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from enum import Enum
from .whitelist import is_trusted_process

logger = logging.getLogger(__name__)

# ==========================================================
# ENUMS - Advanced Detection Types
# ==========================================================
class IndicatorSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IndicatorType(str, Enum):
    # Basic types
    HIDDEN_PROCESS = "hidden_process"
    PROCESS_HOLLOWING = "process_hollowing"
    SUSPICIOUS_POWERSHELL = "suspicious_powershell"
    HIGH_ENTROPY = "high_entropy"
    SUSPICIOUS_NETWORK = "suspicious_network"
    FILELESS_MALWARE = "fileless_malware"
    CODE_INJECTION = "code_injection"
    SUSPICIOUS_DLL = "suspicious_dll"
    C2_BEACONING = "c2_beaconing"
    ENCODED_PAYLOAD = "encoded_payload"
    
    # Advanced types
    PROCESS_ANOMALY = "process_anomaly"
    POWERSHELL_THREAT = "powershell_threat"
    RANSOMWARE_INDICATOR = "ransomware_indicator"
    ROOTKIT_INDICATOR = "rootkit_indicator"
    FILESS_ATTACK = "fileless_attack"
    INJECTION_DETECTED = "injection_detected"


# ==========================================================
# MALWARE INDICATOR DATACLASS
# ==========================================================
@dataclass
class MalwareIndicator:
    indicator_type: IndicatorType
    severity: IndicatorSeverity
    description: str
    process_name: str = None
    pid: int = None
    details: Dict[str, Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            'indicator_type': self.indicator_type.value,
            'severity': self.severity.value,
            'description': self.description,
            'process_name': self.process_name,
            'pid': self.pid,
            'details': self.details or {}
        }


# ==========================================================
# KNOWLEDGE BASE - Signatures & Patterns
# ==========================================================

# Known C2 ports (common malware ports)
KNOWN_C2_PORTS = {4444, 5555, 6666, 31337, 8080, 8443, 4443, 5554, 6667, 8888, 9001, 9002, 1337, 12345, 27374, 1234, 5555, 6666}

# Known C2 IP patterns (partial - for matching)
KNOWN_C2_PATTERNS = [
    r'^185\.', r'^91\.', r'^193\.', r'^46\.',  # Known malicious ranges
    r'^95\.', r'^194\.', r'^212\.', r'^178\.',
    r'^192\.99\.', r'^192\.200\.',  # Hosting providers often used for C2
    r'^104\.', r'^107\.', r'^108\.',  # Cloudflare
]

# Suspicious PowerShell patterns
POWERSHELL_HIGH_RISK = [
    r'(-enc\s+|/enc\s+|-encodedcommand|/encodedcommand)',
    r'(FromBase64String|IEX)',
    r'(Invoke-Expression|iex)',
    r'(DownloadString|DownloadFile|WebClient)',
    r'(Invoke-Mimikatz|Invoke-TheHash)',
    r'(New-Object.*Net\.WebClient)',
    r'(bypass.*executionpolicy|-nop)',
    r'(Set-ExecutionPolicy.*Restricted)',
    r'(Add-Type.*Assembly)',
    r'(Reflection\.Assembly)',
    r'(System\.Runtime\.InteropServices)',
    r'(CryptoStream|Cryptography)',
    r'(aes|SymmetricAlgorithm)',
]

POWERSHELL_MEDIUM_RISK = [
    r'(powershell\.exe|-powershell)',
    r'(cmd\.exe\/c|cmd\.exe)',
    r'(wscript|cscript)',
    r'(mshta|vbscript)',
    r'(regsvr32|rundll32)',
    r'(certutil|bitsadmin|msiexec|wmic)',
    r'(webclient|downloadstring)',
    r'(start-process|invoke-webrequest)',
    r'(ConvertTo-SecureString)',
]

# Ransomware file extensions
RANSOMWARE_EXTENSIONS = [
    '.encrypted', '.locked', '.crypto', '.crypt', '.crypted', '.lock', '.locky',
    '.xyz', '.zen', '.cerber', '.ctb', '.cryptolocker', '.cryptowall',
    '.onion', '.wallet', '.key', '.odin', '.crime', '.crab', '.lockbit',
    '.revoke', '.backup', '.encrypted', '.enigma', '.vens', '.locked',
]

# Ransomware ransom note patterns
RANSOM_NOTE_PATTERNS = [
    r'your files are encrypted',
    r'ransomware',
    r'pay.*bitcoin',
    r'pay.*btc',
    r'decrypt.*files',
    r'all your files',
    r'private key',
    r'wallets?.*bitcoin',
    r'\.onion',
    r'decryption.*key',
]

# Encryption API calls (Windows)
ENCRYPTION_API_PATTERNS = [
    r'CryptEncrypt', r'CryptDecrypt', r'BCryptEncrypt', r'BCryptDecrypt',
    r'CreateFile.*\.encrypted', r'WriteFile.*\.encrypted',
]

# Suspicious DLL patterns
SUSPICIOUS_DLL_PATTERNS = [
    r'(injector|hook|payload|reflective|malicious)',
    r'(mimikatz|kiwi|lsass)',
    r'(metasploit|cobalt|beacon|c2)',
    r'(shellcode|payload|stage)',
    r'(keylog|hook|dll)',
    r'\.tmp\.dll$', r'temp.*\.dll',
]

# Rootkit/Inline hook patterns
ROOTKIT_PATTERNS = [
    r'Inline Hook', r'IAT Hook', r'EAT Hook',
    r'SSDT.*hook', r'IDT.*hook',
    r'hidden.*process', r'dkom',
]

# Fileless attack patterns
FILLESS_PATTERNS = [
    r'WMI.*Persistence', r'WMI.*Subscription',
    r'Registry.*Run', r'Registry.*AutoRun',
    r'Scheduled.*Task',
    r'HKLM\\.*Run', r'HKCU\\.*Run',
    r'powershell.*-nop.*-w.*hidden',
    r'regsvr32.*\.dll',
    r'rundll32.*\.dll.*entry',
    r'wscript.*\.js',
    r'cscript.*\.vbs',
]

# Suspicious process names
SUSPICIOUS_PROCESS_PATTERNS = [
    r'(mimikatz|kiwi|pwdump)',
    r'(metasploit|msfconsole|msfvenom)',
    r'(cobalt|beacon|empire)',
    r'(nc\.exe|ncat|netcat)',
    r'(psexec|wmiexec|smbexec)',
    r'(procdump|lsass)',
    r'(powershell.*-enc|cmd.*\/c)',
    r'(cmd\.exe.*\/c)',
    r'(svchost.*-k|services\.exe)',
    r'(taskmgr|procexp|processhacker)',
    r'(registry|hijack)',
    r'(pass.*list|hash.*dump)',
    r'(rev.*shell|bind.*shell)',
    r'(payload|shellcode)',
    r'(guest|admin).*account',
]

# DNS patterns for C2 detection
SUSPICIOUS_DNS_PATTERNS = [
    r'\.onion$', r'\.i2p$',
    r'^api\..*\.tk$', r'^www\..*\.ga$',
    r'(pastebin|github).*\.io',
    r'^[a-z]{8,}\.(xyz|top|click|gq|ml|cf)$',  # DGA-like domains
]

# Known legitimate processes that can be exploited
LEGITIMATE_SUSPICIOUS = [
    'svchost.exe', 'services.exe', 'lsass.exe', 
    'explorer.exe', 'winlogon.exe', 'csrss.exe',
    'smss.exe', 'dwm.exe', 'rundll32.exe'
]


# ==========================================================
# HELPER FUNCTIONS
# ==========================================================

# ==========================================================
# HELPER FUNCTIONS
# ==========================================================

def safe_get(obj, key, default=None):
    """Safely get attribute from dict or object"""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)

def decode_base64(s: str) -> Optional[str]:
    """Attempt to decode base64 string"""
    import base64
    try:
        # Remove common prefixes
        s = re.sub(r'^[a-zA-Z0-9+/]+::[a-zA-Z0-9+/=]+', '', s)
        return base64.b64decode(s).decode('utf-8', errors='ignore')
    except:
        return None

def check_pattern_in_list(text: str, patterns: List[str]) -> List[str]:
    """Check which patterns match in text"""
    if not text:
        return []
    matches = []
    text_lower = text.lower()
    for pattern in patterns:
        if re.search(pattern, text_lower, re.IGNORECASE):
            matches.append(pattern)
    return matches

def is_likely_encrypted(content: str) -> bool:
    """Check if content appears to be encrypted/obfuscated"""
    if not content:
        return False
    # Check entropy-like indicators
    alphanumeric = sum(c.isalnum() for c in content)
    total = len(content)
    if total > 0 and alphanumeric / total > 0.8:
        # High alphanumeric ratio + mixed case might be encoded
        return True
    # Check for base64-like patterns
    if re.match(r'^[A-Za-z0-9+/]+=*$', content[:100]):
        return True
    return False


# ==========================================================
# MAIN DETECTION ENGINE
# ==========================================================

def run_system_detection(data: Dict[str, Any]) -> List[MalwareIndicator]:
    """
    Advanced threat detection engine
    Analyzes processes, network, DLLs, entropy, strings for various threats
    """
    indicators: List[MalwareIndicator] = []
    
    # Extract data collections
    processes = data.get("processes", [])
    network = data.get("network_connections", [])
    dlls = data.get("dlls", [])
    entropy_regions = data.get("entropy_regions", [])
    suspicious_strings = data.get("suspicious_strings", [])
    
    # Run all detection modules
    indicators.extend(_detect_process_anomalies(processes, suspicious_strings))
    # The PowerShell detection is now handled by a dedicated modular detector.
    # The Injection detection is now handled by a dedicated modular detector.
    # The Ransomware detection is now handled by a dedicated modular detector.
    # The Rootkit detection is now handled by a dedicated modular detector.
    # The C2 detection is now handled by a dedicated modular detector.
    # The Fileless attack detection is now handled by dedicated modular detectors (persistence, fileless).
    
    return indicators

# ==========================================================
# ADVANCED DETECTION MODULES
# ==========================================================

def _detect_process_anomalies(processes: List[Any], strings: List[Any]) -> List[MalwareIndicator]:
    """Detect hidden processes and process anomalies"""
    indicators = []
    
    # Get all PIDs
    all_pids = set()
    for p in processes:
        pid = getattr(p, "pid", None) or p.get("pid", 0)
        if pid:
            all_pids.add(pid)
    
    for p in processes:
        name = safe_get(p, "name", "")
        pid = safe_get(p, "pid", 0)
        ppid = safe_get(p, "ppid", 0)
        cmdline = safe_get(p, "command_line", "")
        path = safe_get(p, "path", "")
        
        # FP-001 Fix: Get parent info and check against whitelist
        parent_name = None
        if ppid:
            parent_proc = next((parent for parent in processes if safe_get(parent, 'pid') == ppid), None)
            if parent_proc:
                parent_name = safe_get(parent_proc, 'name')

        if is_trusted_process(name, path, parent_name):
            continue

        # Check for suspicious process names
        suspicious_matches = check_pattern_in_list(name, SUSPICIOUS_PROCESS_PATTERNS)
        if suspicious_matches:
            indicators.append(MalwareIndicator(
                indicator_type=IndicatorType.PROCESS_ANOMALY,
                severity=IndicatorSeverity.HIGH,
                description=f"Suspicious process name detected: {name} - matched patterns: {', '.join(suspicious_matches[:2])}",
                process_name=name,
                pid=pid,
                details={"patterns": suspicious_matches, "path": path}
            ))
        
        # Check for parent process spoofing
        if ppid:
            # Common PPID spoofing - child of suspicious parent
            suspicious_ppid = {0, 4}  # 0 = System Idle, 4 = System
            if ppid in suspicious_ppid and name.lower() not in ['system', 'smss', 'csrss', 'wininit']:
                indicators.append(MalwareIndicator(
                    indicator_type=IndicatorType.PROCESS_ANOMALY,
                    severity=IndicatorSeverity.MEDIUM,
                    description=f"Possible parent process spoofing: {name} (PPID={ppid})",
                    process_name=name,
                    pid=pid,
                    details={"ppid": ppid}
                ))
        
        # Check for suspicious command lines
        cmd_suspicious = check_pattern_in_list(cmdline, [
            r'(mimikatz|kiwi)',
            r'(metasploit|cobalt)',
            r'(nc\.exe|ncat|netcat)',
            r'(psexec|wmiexec)',
            r'(procdump|lsass)',
            r'(-enc\s+|-encodedcommand)',
            r'(downloadstring|downloadfile)',
        ])
        if cmd_suspicious:
            indicators.append(MalwareIndicator(
                indicator_type=IndicatorType.PROCESS_ANOMALY,
                severity=IndicatorSeverity.CRITICAL,
                description=f"Suspicious command line in {name}: {cmdline[:80]}",
                process_name=name,
                pid=pid,
                details={"command_line": cmdline, "patterns": cmd_suspicious}
            ))
        
        # Check for processes from unusual locations
        if path:
            unusual_paths = ['\\temp\\', '\\tmp\\', '\\appdata\\local\\temp', 
                           '\\\\', '/tmp/', '/var/tmp/', 'C:\\$Recycle.Bin']
            if any(p in path.lower() for p in unusual_paths):
                indicators.append(MalwareIndicator(
                    indicator_type=IndicatorType.PROCESS_ANOMALY,
                    severity=IndicatorSeverity.MEDIUM,
                    description=f"Process from unusual location: {name} at {path}",
                    process_name=name,
                    pid=pid,
                    details={"path": path}
                ))
    
    return indicators


# ==========================================================
# SUMMARY COMPUTATION
# ==========================================================
