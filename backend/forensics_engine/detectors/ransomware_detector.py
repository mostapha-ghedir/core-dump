# backend/forensics_engine/detectors/ransomware_detector.py
"""
Advanced Ransomware Detector - Enhanced Version
=================================================
Fixed Issues:
1. False positives on ALL processes (was flagging everything as ransomware_family_match)
2. Over-matching on Windows system processes
3. Missing context-aware detection with proper whitelist

Detection Techniques:
1. File Encryption Patterns (Mass file ops, extensions, ransom notes)
2. Cryptographic Indicators (Keys in memory, high entropy, API calls)
3. Evasion Techniques (Security bypasses, shadow copy/backup deletion)
4. C2 Communication (Beaconing, Tor)
5. Ransomware Family Identification (with whitelist filtering)
"""

import re
from typing import List, Dict, Any, Optional, Set
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, SuspiciousStringModel, NetworkConnectionModel, RegistryKeyModel,
    EntropyRegionModel, CryptoMaterialModel, ScheduledTaskModel, ServiceModel,
    RansomwareIndicatorModel, RansomwareIndicatorType, RiskLevel,
    IndicatorConfidence, AttackStage, RansomwareFamily
)
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    check_malware_pattern,
    TRUSTED_SYSTEM_PROCESSES,
    MALWARE_PROCESS_PATTERNS,
    SUSPICIOUS_PATHS
)

# Legitimate Windows processes that use encryption - don't flag these
LEGITIMATE_ENCRYPTION_PROCESSES = {
    'lsass.exe',  # LSASS uses encryption for credential storage
    'services.exe',  # Windows services
    'svchost.exe',  # Service host
    'searchindexer.exe',  # Search indexing
    'runtimebroker.exe',  # UWP apps
    'backgroundtaskhost.exe',  # Background tasks
    'dwm.exe',  # Desktop Window Manager
    'explorer.exe',  # File explorer
    'chrome.exe', 'firefox.exe', 'msedge.exe',  # Browsers (TLS encryption)
    'onedrive.exe', 'dropbox.exe',  # Cloud storage (encryption)
}

# Minimum thresholds to reduce false positives
MIN_RANSOM_NOTE_LENGTH = 50
MIN_ENCRYPTION_KEY_LENGTH = 20
MIN_ENTROPY_THRESHOLD = 7.5
MIN_FILE_COUNT_THRESHOLD = 50


RANSOM_NOTE_PATTERNS = [
    r'your files are encrypted', r'ransomware', r'pay.*bitcoin', r'pay.*btc',
    r'decrypt.*files', r'all your files', r'private key', r'wallets?.*bitcoin',
    r'\.onion', r'decryption.*key', r'your files have been encrypted',
    r'restore your files', r'bitcoin payment', r'payment instructions',
    r'encrypt.*your files', r'decryption tool', r'\!\_readme\_\!\.txt',
    r'how to decrypt', r'contact.*bitcoin', r'your personal id',
    r'your network has been encrypted', r'files have been encrypted',
    r'recover your files', r'contact us at',
]

ENCRYPTION_API_PATTERNS = [
    r'CryptEncrypt', r'CryptDecrypt', r'BCryptEncrypt', r'BCryptDecrypt',
    r'CryptGenKey', r'CryptImportKey',
]

RANSOMWARE_EXTENSIONS = [
    '.encrypted', '.locked', '.crypto', '.crypt', '.crypted', '.lock', '.locky',
    '.xyz', '.zen', '.cerber', '.ctb', '.cryptolocker', '.cryptowall',
    '.onion', '.wallet', '.key', '.odin', '.crime', '.crab', '.lockbit', '.enc',
    '.blackcat', '.alphabet', '.avos', '.encrypted', '.locked', '.revoke', '.crypt',
]

RANSOMWARE_EXTENSIONS_SPECIFIC = {
    ".lockbit": RansomwareFamily.LOCKBIT,
    ".enc": RansomwareFamily.UNKNOWN,
    ".crypt": RansomwareFamily.UNKNOWN,
    ".alphv": RansomwareFamily.BLACKCAT,
    ".blackcat": RansomwareFamily.BLACKCAT,
    ".ryuk": RansomwareFamily.RYUK,
    ".revil": RansomwareFamily.REVIL,
    ".sodinokibi": RansomwareFamily.REVIL,
    ".maze": RansomwareFamily.MAZE,
    ".conti": RansomwareFamily.CONTI,
    ".babuk": RansomwareFamily.BABUK,
    ".darkside": RansomwareFamily.DARKSIDE,
    ".blackmatter": RansomwareFamily.BLACKMATTER,
    ".hive": RansomwareFamily.HIVE,
    ".clop": RansomwareFamily.CLOP,
    ".wannacry": RansomwareFamily.WANNACRY,
    ".cerber": RansomwareFamily.CERBER,
    ".locky": RansomwareFamily.LOCKY,
    ".phobos": RansomwareFamily.PHOBOS,
    ".dharma": RansomwareFamily.DHARM,
    ".crysis": RansomwareFamily.CRYSIS,
}

SHADOW_COPY_COMMANDS = [
    r'vssadmin.*delete', r'vssadmin.*shadow', r'wmic.*shadowcopy', 
    r'wmic.*shadowcopy.*delete', # Ensure explicit delete matches
    r'wmic(\.exe)?\s+shadowcopy\s+delete', # Strict wmic pattern
    r'shadowcopy.*delete', # Broad catch-all for wmic/powershell
    r'wmic.*shadow.*del', # Catch variations like 'shadowcopy' or 'shadow'
    r'wmic.*shadowcopy.*call.*create', # Sometimes used to verify before delete
    r'wmic.*shadowcopy.*delet', # More robust wmic pattern
    r'powershell.*shadowcopy', r'vssadmin.*resize',
    r'bcdedit.*recoveryenabled', r'bcdedit.*bootstatuspolicy', 
    r'wbadmin.*delete.*catalog', r'wbadmin.*delete.*systemstatebackup'
]

SECURITY_BYPASS_COMMANDS = [
    r'sc\s+stop\s+(wscsvc|windefend|mpssvc)',
    r'netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off',
    r'wevtutil\s+cl\s+(system|security|application)',
    r'bcdedit.*recoveryenabled\s+no',
    r'reg\s+add.*disable.*security',
]

YARA_RANSOMWARE_FAMILIES = {
    "LockBit": [r'lockbit'],
    "BlackCat": [r'blackcat', r'alphv'],
    "Ryuk": [r'ryuk'],
    "REvil": [r'revil', r'sodinokibi'],
    "Conti": [r'conti'],
    "WannaCry": [r'wannacry'],
    "Cerber": [r'cerber'],
}


def detect_ransomware(
    processes: List[ProcessModel],
    strings: List[SuspiciousStringModel],
    network: List[NetworkConnectionModel],
    handles: List[Dict[str, Any]] = None,
    registry: List[RegistryKeyModel] = None,
    entropy_regions: List[EntropyRegionModel] = None,
    crypto_materials: List[CryptoMaterialModel] = None,
    filescan: List[Dict[str, Any]] = None,
    yarascan_results: List[Dict[str, Any]] = None,
    services: List[ServiceModel] = None,
) -> List[RansomwareIndicatorModel]:
    """
    Enhanced Ransomware Detection with Context Awareness
    """
    indicators = []
    
    handles = handles or []
    registry = registry or []
    entropy_regions = entropy_regions or []
    crypto_materials = crypto_materials or []
    filescan = filescan or []
    yarascan_results = yarascan_results or []
    services = services or []

    # Create maps for quick lookup
    proc_map = {p.get('pid') if isinstance(p, dict) else p.pid: p for p in processes}
    trusted_pids = set()
    
    # Pre-filter: Build set of trusted process names for quick lookup
    trusted_names = set()
    for proc in processes:
        name = proc.get('name', '') if isinstance(proc, dict) else proc.name
        if is_trusted_process(name):
            pid = proc.get('pid') if isinstance(proc, dict) else proc.pid
            trusted_names.add(name.lower())
            if pid:
                trusted_pids.add(pid)

    # 1. KNOWN MALWARE PROCESS DETECTION (PRIORITY)
    # Only flag processes that match actual ransomware patterns
    for process in processes:
        pid = process.get('pid') if isinstance(process, dict) else process.pid
        name = process.get('name', '') if isinstance(process, dict) else process.name
        cmdline = process.get('command_line', '') if isinstance(process, dict) else (process.command_line or '')
        
        # Skip if it's a trusted Windows process
        if is_trusted_process(name):
            continue
        
        name_lower = name.lower()
        
        # Skip legitimate processes that use encryption
        if name_lower in LEGITIMATE_ENCRYPTION_PROCESSES:
            continue
        
        # Check for known ransomware patterns - only flag if type is "ransomware"
        mal_check = check_malware_pattern(name, cmdline)
        if mal_check.get("matched") and mal_check.get("type") == "ransomware":
            family = mal_check.get('family', 'UNKNOWN').upper()
            try:
                ransome_family = RansomwareFamily(family)
            except ValueError:
                ransome_family = RansomwareFamily.UNKNOWN
            
            indicators.append(RansomwareIndicatorModel(
                pid=pid or 0,
                process_name=name or "unknown",
                indicator_type=RansomwareIndicatorType.RANSOMWARE_FAMILY_MATCH,
                description=f"Process matches known ransomware pattern ({family})",
                ransomware_family=ransome_family,
                severity=RiskLevel.CRITICAL,
                is_suspicious=True,
                confidence=IndicatorConfidence.CONFIRMED,
                flags=["ransomware", "known_malware", mal_check.get('family', 'unknown').lower()]
            ))

    # 2. SUSPICIOUS STRINGS FOR RANSOMWARE ARTIFACTS
    # Track seen indicators
    seen_strings = set()
    
    for s in strings:
        value = s.value if hasattr(s, 'value') else s.get('value', '')
        if not value or len(value) < MIN_RANSOM_NOTE_LENGTH:
            continue
            
        pid = s.pid if hasattr(s, 'pid') else s.get('pid', 0) or 0
        process_name = s.process_name if hasattr(s, 'process_name') else s.get('process_name', 'unknown') or ""
        value_lower = value.lower()
        
        # NOTE: We do NOT use is_trusted_process() here because malware can inject
        # ransom notes into legitimate processes like explorer.exe or rundll32.exe.
        # Instead, we only whitelist specific apps known for benign encryption-related text.
        if process_name and process_name.lower() in LEGITIMATE_ENCRYPTION_PROCESSES:
            continue
        
        # Ransom Note Detection - only flag meaningful content
        if any(re.search(pattern, value_lower) for pattern in RANSOM_NOTE_PATTERNS):
            # Skip common false positives
            skip_patterns = ['windows', 'microsoft', 'google', 'amazon', 'facebook']
            if any(skip in value_lower for skip in skip_patterns):
                if len(value) < 100:  # Short matches on legit sites
                    continue
            
            indicator_key = ('ransom_note', value[:50])
            if indicator_key not in seen_strings:
                seen_strings.add(indicator_key)
                indicators.append(RansomwareIndicatorModel(
                    pid=pid,
                    process_name=process_name or "unknown",
                    indicator_type=RansomwareIndicatorType.RANSOM_NOTE_CREATION,
                    description=f"Ransom note content detected: {value[:100]}...",
                    ransom_note_content=value[:500],
                    severity=RiskLevel.CRITICAL,
                    is_suspicious=True,
                    confidence=IndicatorConfidence.HIGH,
                    flags=["ransomware", "ransom_note"]
                ))

        # Encryption API Calls (with context)
        if any(re.search(pattern, value) for pattern in ENCRYPTION_API_PATTERNS):
            # Only flag if combined with suspicious context
            mal_check = check_malware_pattern(process_name or "", value)
            if mal_check.get("matched"):
                indicators.append(RansomwareIndicatorModel(
                    pid=pid,
                    process_name=process_name or "unknown",
                    indicator_type=RansomwareIndicatorType.ENCRYPTION_API_CALLS,
                    description=f"Encryption API call found in suspicious context",
                    severity=RiskLevel.HIGH,
                    is_suspicious=True,
                    flags=["ransomware", "crypto_api"]
                ))

        # Encryption Key Patterns - only flag in suspicious contexts
        if process_name and not is_trusted_process(process_name):
            if process_name.lower() in LEGITIMATE_ENCRYPTION_PROCESSES:
                continue
            
            if re.search(r'(aes.*key|rsa.*key|private.*key|encryption.*key)', value_lower):
                # Only flag if combined with suspicious context
                if len(value) > MIN_ENCRYPTION_KEY_LENGTH and any(s in value_lower for s in ['crypto', 'encrypt', 'ransom', 'lock']):
                    indicators.append(RansomwareIndicatorModel(
                        pid=pid,
                        process_name=process_name or "unknown",
                        indicator_type=RansomwareIndicatorType.CRYPTO_KEY_DETECTION,
                        description=f"Potential encryption key material detected in suspicious process",
                        detected_key=value[:200],
                        severity=RiskLevel.HIGH,
                        is_suspicious=True,
                        flags=["ransomware", "key_material"]
                    ))

        # Known Ransomware Extensions
        for ext in RANSOMWARE_EXTENSIONS:
            if ext in value_lower:
                indicators.append(RansomwareIndicatorModel(
                    pid=pid,
                    process_name=process_name or "unknown",
                    indicator_type=RansomwareIndicatorType.ENCRYPTED_FILE_EXTENSION,
                    description=f"Known ransomware file extension '{ext}' found",
                    encrypted_extensions=[ext],
                    severity=RiskLevel.HIGH,
                    is_suspicious=True,
                    flags=["ransomware", "file_extension"]
                ))
                break

    # 3. EVASION TECHNIQUES (THESE ARE HIGHLY SUSPICIOUS)
    for process in processes:
        pid = process.get('pid') if isinstance(process, dict) else process.pid
        name = process.get('name', '') if isinstance(process, dict) else process.name
        cmdline = process.get('command_line', '') if isinstance(process, dict) else (process.command_line or '')
        
        # Shadow Copy Deletion - ALWAYS suspicious regardless of process
        if any(re.search(pattern, cmdline, re.IGNORECASE) for pattern in SHADOW_COPY_COMMANDS):
            indicators.append(RansomwareIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=RansomwareIndicatorType.SHADOW_COPY_DELETION,
                description=f"Attempt to delete volume shadow copies (common ransomware tactic)",
                severity=RiskLevel.CRITICAL,
                mitre_tactics=["Impact"],
                mitre_techniques=["T1490"],
                is_suspicious=True,
                flags=["ransomware", "shadow_copy_deletion"]
            ))
        
        # Recovery Disabling
        if "bcdedit" in cmdline.lower() and "recoveryenabled" in cmdline.lower():
            indicators.append(RansomwareIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=RansomwareIndicatorType.SHADOW_COPY_DELETION,
                description="Attempt to disable boot recovery",
                severity=RiskLevel.HIGH,
                is_suspicious=True,
                mitre_tactics=["Impact"],
                mitre_techniques=["T1490"],
                flags=["ransomware", "recovery_disabling"]
            ))

        # Security Bypass Commands
        if any(re.search(pattern, cmdline, re.IGNORECASE) for pattern in SECURITY_BYPASS_COMMANDS):
            indicators.append(RansomwareIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=RansomwareIndicatorType.SECURITY_BYPASS,
                description=f"Security bypass command detected: {cmdline[:80]}",
                severity=RiskLevel.CRITICAL,
                mitre_tactics=["Defense Evasion"],
                mitre_techniques=["T1562"],
                is_suspicious=True,
                flags=["ransomware", "security_bypass"]
            ))

    # 4. C2 COMMUNICATION (TOR & SUSPICIOUS PORTS)
    suspicious_ransomware_ports = {4444, 5555, 6666, 8888, 9800}
    for conn in network:
        # Handle both dict and Pydantic model
        if isinstance(conn, dict):
            remote_addr = conn.get('remote_address') or ''
            remote_port = conn.get('remote_port')
            process_name = conn.get('process_name') or 'unknown'
            pid = conn.get('pid')
        else:
            remote_addr = conn.remote_address or ''
            remote_port = conn.remote_port
            process_name = conn.process_name or 'unknown'
            pid = conn.pid
        
        # Skip trusted processes
        if is_trusted_process(process_name):
            continue
        
        # Tor exit nodes
        if '.onion' in remote_addr.lower():
            indicators.append(RansomwareIndicatorModel(
                pid=pid,
                process_name=process_name,
                indicator_type=RansomwareIndicatorType.TOR_CONNECTION,
                description=f"Connection to Tor network (.onion)",
                mitre_tactics=["Command and Control"],
                mitre_techniques=["T1090.003"],
                evidence={"connection": conn if isinstance(conn, dict) else conn.model_dump()},
                severity=RiskLevel.HIGH,
                is_suspicious=True,
                flags=["ransomware", "tor_connection", "c2"]
            ))
        
        # Known ransomware ports (not 443 which is common HTTPS)
        if remote_port in suspicious_ransomware_ports:
            indicators.append(RansomwareIndicatorModel(
                pid=pid,
                process_name=process_name,
                indicator_type=RansomwareIndicatorType.C2_COMMUNICATION,
                description=f"Connection to known ransomware C2 port: {remote_port}",
                severity=RiskLevel.HIGH,
                is_suspicious=True,
                flags=["ransomware", "c2", "suspicious_port"]
            ))

    # 5. CRYPTOGRAPHIC INDICATORS (KEYS & HIGH ENTROPY)
    for crypto_mat in crypto_materials:
        key_type = crypto_mat.get('key_type') if isinstance(crypto_mat, dict) else getattr(crypto_mat, 'key_type', None)
        pid = crypto_mat.get('pid') if isinstance(crypto_mat, dict) else getattr(crypto_mat, 'pid', 0)
        process_name = crypto_mat.get('process_name') if isinstance(crypto_mat, dict) else getattr(crypto_mat, 'process_name', 'unknown')
        
        if key_type in ['AES_KEY', 'RSA_PRIVATE_KEY', 'RSA_PUBLIC_KEY']:
            indicators.append(RansomwareIndicatorModel(
                pid=pid or 0,
                process_name=process_name,
                indicator_type=RansomwareIndicatorType.CRYPTO_KEY_DETECTION,
                description=f"Encryption key ({key_type}) found in memory",
                encryption_keys_found=[key_type],
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.CONFIRMED,
                mitre_tactics=["Impact"],
                mitre_techniques=["T1486"],
                is_suspicious=True,
                flags=["ransomware", "crypto_key"]
            ))

    for region in entropy_regions:
        entropy = region.get('entropy', 0) if isinstance(region, dict) else getattr(region, 'entropy', 0)
        protection = region.get('protection', '') if isinstance(region, dict) else getattr(region, 'protection', '')
        private_memory = region.get('private_memory', False) if isinstance(region, dict) else getattr(region, 'private_memory', False)
        pid = region.get('pid', 0) if isinstance(region, dict) else getattr(region, 'pid', 0)
        process_name = region.get('process_name', 'unknown') if isinstance(region, dict) else getattr(region, 'process_name', 'unknown') or 'unknown'
        
        # Skip trusted processes
        if is_trusted_process(process_name):
            continue
        
        # Skip legitimate encryption processes
        if process_name.lower() in LEGITIMATE_ENCRYPTION_PROCESSES:
            continue
            
        # High Entropy + Execute + Private Memory = Suspicious (with higher threshold)
        if entropy > MIN_ENTROPY_THRESHOLD and protection and "execute" in protection.lower() and private_memory:
            indicators.append(RansomwareIndicatorModel(
                pid=pid or 0,
                process_name=process_name,
                indicator_type=RansomwareIndicatorType.HIGH_ENTROPY_REGION,
                description=f"High entropy ({entropy:.2f}) executable private memory - potential packed/encrypted code",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                mitre_tactics=["Defense Evasion"],
                mitre_techniques=["T1027"],
                is_suspicious=True,
                flags=["ransomware", "high_entropy"]
            ))

    # 6. FILE SYSTEM ANOMALIES (FILESCAN)
    for f in filescan:
        file_name = f.get('name', '').lower()
        
        # Known Ransomware Extensions
        for ext, family in RANSOMWARE_EXTENSIONS_SPECIFIC.items():
            if file_name.endswith(ext):
                indicators.append(RansomwareIndicatorModel(
                    pid=f.get('pid', 0),
                    process_name=f.get('process_name', 'unknown'),
                    indicator_type=RansomwareIndicatorType.KNOWN_RANSOM_EXTENSION,
                    description=f"File with ransomware extension '{ext}' detected",
                    ransomware_family=family,
                    targeted_extensions=[ext],
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.HIGH,
                    mitre_tactics=["Impact"],
                    mitre_techniques=["T1486"],
                    is_suspicious=True,
                    flags=["ransomware", "file_extension"]
                ))

    # 7. YARA MATCHES
    for yara_match in yarascan_results:
        rule_name = yara_match.get('rule', '').lower()
        family_match = _identify_ransomware_family_from_string(rule_name)
        if family_match and family_match != RansomwareFamily.UNKNOWN:
            indicators.append(RansomwareIndicatorModel(
                pid=yara_match.get('pid', 0),
                process_name=yara_match.get('process_name', 'unknown'),
                indicator_type=RansomwareIndicatorType.RANSOMWARE_FAMILY_MATCH,
                description=f"YARA match indicates {family_match.value} ransomware",
                ransomware_family=family_match,
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.CONFIRMED,
                mitre_tactics=["Impact"],
                mitre_techniques=["T1486"],
                is_suspicious=True,
                flags=["ransomware", "yara", family_match.value]
            ))

    # 8. MASS FILE OPERATIONS (BEHAVIORAL)
    _detect_mass_file_operations(handles, processes, indicators)

    # 10. HANDLE-BASED ENCRYPTED FILE DETECTION (Process Specific)
    # This links the encryption activity directly to the PID holding the handle
    for h in handles:
        h_name = str(h.get('name', '')).lower()
        pid = h.get('pid', 0)
        if not h_name or not pid:
            continue
            
        for ext in RANSOMWARE_EXTENSIONS:
            if h_name.endswith(ext):
                proc_name = next((p.name for p in processes if p.pid == pid), "unknown")
                indicators.append(RansomwareIndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=RansomwareIndicatorType.ENCRYPTED_FILE_EXTENSION,
                    description=f"Process holds handle to encrypted file: {h_name}",
                    severity=RiskLevel.CRITICAL,
                    is_suspicious=True,
                    flags=["ransomware", "active_encryption", ext]
                ))

    # 9. IMPACT ASSESSMENT (Encrypted Files Analysis)
    _detect_encrypted_files_impact(filescan, handles, indicators)

    # Deduplicate
    unique_indicators = {(i.pid or 0, i.description[:100]): i for i in indicators}
    return list(unique_indicators.values())


def _detect_mass_file_operations(
    handles: List[Dict[str, Any]],
    processes: List[ProcessModel],
    indicators: List[RansomwareIndicatorModel]
) -> None:
    """Detect mass file encryption behavior"""
    
    # Build trusted process set
    trusted_names = {p.get('name', '').lower() if isinstance(p, dict) else p.name.lower() 
                     for p in processes 
                     if is_trusted_process(p.get('name', '') if isinstance(p, dict) else p.name)}
    
    handle_stats: Dict[int, Dict] = {}
    
    for handle in handles:
        if handle.get('type') == 'File':
            pid = handle.get('pid', 0)
            name = str(handle.get('name', '')).lower()
            
            # Skip if source process is trusted
            source_proc = next((p for p in processes if (p.get('pid') if isinstance(p, dict) else p.pid) == pid), None)
            if source_proc:
                proc_name = source_proc.get('name', '') if isinstance(source_proc, dict) else source_proc.name
                if is_trusted_process(proc_name):
                    continue
            
            if pid not in handle_stats:
                handle_stats[pid] = {'total': 0, 'docs': 0}
            
            handle_stats[pid]['total'] += 1
            
            if any(ext in name for ext in ['.doc', '.xls', '.ppt', '.pdf', '.jpg', '.png', '.db', '.sql', '.docx', '.xlsx']):
                handle_stats[pid]['docs'] += 1
    
    for proc in processes:
        pid = proc.get('pid') if isinstance(proc, dict) else proc.pid
        name = proc.get('name') if isinstance(proc, dict) else proc.name
        
        if is_trusted_process(name):
            continue
            
        stats = handle_stats.get(pid, {'total': 0, 'docs': 0})
        if stats['docs'] > 50 and stats['total'] > 100:
            indicators.append(RansomwareIndicatorModel(
                pid=pid,
                process_name=name,
                indicator_type=RansomwareIndicatorType.FILE_MODIFICATION_FLOOD,
                description=f"Process opened {stats['docs']} user document handles - mass file access",
                severity=RiskLevel.HIGH,
                is_suspicious=True,
                flags=["ransomware", "mass_file_access"]
            ))


def _detect_encrypted_files_impact(
    filescan: List[Dict[str, Any]],
    handles: List[Dict[str, Any]],
    indicators: List[RansomwareIndicatorModel]
) -> None:
    """
    Impact Assessment: Count encrypted files to estimate damage.
    """
    encrypted_count = 0
    affected_extensions = set()
    
    # 1. Check filescan
    for f in filescan:
        name = str(f.get('name', '')).lower()
        for ext in RANSOMWARE_EXTENSIONS:
            if name.endswith(ext):
                encrypted_count += 1
                affected_extensions.add(ext)
                break

    # 2. Check handles (active encryption)
    for h in handles:
        if h.get('type') == 'File':
            name = str(h.get('name', '')).lower()
            for ext in RANSOMWARE_EXTENSIONS:
                if name.endswith(ext):
                    encrypted_count += 1
                    affected_extensions.add(ext)
                    break

    if encrypted_count > 0:
        indicators.append(RansomwareIndicatorModel(
            pid=0,
            process_name="Impact Assessment",
            indicator_type=RansomwareIndicatorType.KNOWN_RANSOM_EXTENSION,
            description=f"Ransomware Impact: {encrypted_count} encrypted files found. Types: {', '.join(affected_extensions)}",
            severity=RiskLevel.CRITICAL,
            is_suspicious=True,
            flags=["ransomware", "impact_assessment", "data_loss"]
        ))

def _identify_ransomware_family_from_string(text: str) -> RansomwareFamily:
    """Identify ransomware family from string"""
    text_lower = text.lower()
    for family_name, patterns in YARA_RANSOMWARE_FAMILIES.items():
        if any(re.search(p, text_lower) for p in patterns):
            try:
                return RansomwareFamily(family_name.upper())
            except ValueError:
                return RansomwareFamily.UNKNOWN
    
    for ext, family in RANSOMWARE_EXTENSIONS_SPECIFIC.items():
        if ext in text_lower:
            return family
            
    return RansomwareFamily.UNKNOWN
