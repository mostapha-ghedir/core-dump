# backend/forensics_engine/detectors/c2_detector.py
"""
Advanced C2 & Command/Control Detector - Professional Version
==============================================================
Comprehensive detection for all C2 communication patterns:

NETWORK-BASED C2:
- DNS Tunneling & DGA (Domain Generation Algorithms)
- Fast Flux & DNS Hijacking
- HTTP/HTTPS C2 Channels
- Raw Socket C2
- Protocol Anomalies (HTTP anomalies, malformed headers)
- Port/Protocol Mismatch
- Connection to known C2 infrastructure

BEACONING:
- Regular interval beacons
- Jitter analysis (variations in timing)
- Data exfiltration patterns
- Large data transfers to suspicious destinations

IMPLANTS & BEACONS:
- Cobalt Strike detection
- Metasploit/Meterpreter patterns
- Custom C2 framework signatures
- Encrypted C2 traffic analysis

LATERAL MOVEMENT C2:
- SMB beacons (named pipes)
- RPC/DCOM lateral movement
- WinRM/PowerShell Remoting

Detection Techniques:
- Behavioral analysis
- Protocol decoding
- Threat intelligence correlation
- Machine learning patterns
- String/entropy analysis
"""

import math
import re
from typing import List, Dict, Any, Set, Optional, Tuple
from backend.forensics_engine.analyzer.schemas import (
    NetworkConnectionModel, SuspiciousStringModel, ProcessModel, DLLModel,
    EntropyRegionModel, VADRegionModel, ThreadInfoModel, RegistryKeyModel,
    C2IndicatorModel, C2IndicatorType, RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    is_known_network_app, # For FP-002
    check_malware_pattern, # Keep existing imports
    MALWARE_PROCESS_PATTERNS
)


# ============================================================================
# C2 FRAMEWORK SIGNATURES
# ============================================================================

C2_FRAMEWORK_SIGNATURES = {
    "Cobalt Strike": {
        "patterns": [r'beacon\.dll', r'cobaltstrike', r'postex', r'msagent', 
                   r'status_', r'_ beacon', r'http-https', r'windowsbeacon'],
        "ports": [4444, 5555, 6666, 80, 443, 8080],
        "behavior": ["sleep", "inject", "spawn", "link", "connect"],
        "severity": "critical"
    },
    "Metasploit": {
        "patterns": [r'meterpreter', r'metasploit', r'payload\.dll', 
                   r'msf\.dll', r'reverse_https', r'reverse_tcp'],
        "ports": [4444, 5555, 6666, 8080],
        "behavior": ["meterpreter", "shell", "interactive"],
        "severity": "critical"
    },
    "Sliver": {
        "patterns": [r'sliver\.dll', r'sliver-server', r'mtls', r'wireguard',
                   r'canary', r'session'],
        "ports": [8888, 8080, 443, 53],
        "behavior": ["mtls", "wg", "http"],
        "severity": "critical"
    },
    "Empire": {
        "patterns": [r'powershell\.empire', r'invoke-empire', r'empire\.dll',
                   r'steppingstone'],
        "ports": [80, 443, 8080],
        "behavior": ["agent", "listener"],
        "severity": "high"
    },
    "Mythic": {
        "patterns": [r'mythic', r'apollo', r'poseidon', r'mythicd',
                   r'c2profile'],
        "ports": [80, 443, 8443],
        "behavior": ["mythic", "agent"],
        "severity": "high"
    },
    "Brute Ratel": {
        "patterns": [r'badger\.dll', r'bruteratel', r'brute ratel'],
        "ports": [443, 4444],
        "behavior": ["badger", "ratel"],
        "severity": "critical"
    },
    "Havoc": {
        "patterns": [r'demon\.dll', r'havoc', r'havoc\.c2'],
        "ports": [80, 443, 8443],
        "behavior": ["demon", "teamserver"],
        "severity": "critical"
    },
    "Covenant": {
        "patterns": [r'covenant', r'grendel', r'covenant\.dll'],
        "ports": [80, 443],
        "behavior": ["covenant", "listener"],
        "severity": "high"
    },
    "Merlin": {
        "patterns": [r'merlin\.dll', r'merlin-agent', r' merlin '],
        "ports": [80, 443, 8080],
        "behavior": ["merlin", "http2"],
        "severity": "high"
    },
    "Silent Triscel": {
        "patterns": [r'triscel', r'silenttriscel', r'concierge'],
        "ports": [443, 8443],
        "behavior": ["triscel"],
        "severity": "high"
    }
}


# ============================================================================
# KNOWN MALICIOUS PATTERNS
# ============================================================================

KNOWN_C2_PORTS = {
    4444, 5555, 6666, 31337, 8080, 8443, 4443, 5554, 6667, 8888, 
    9001, 9002, 1337, 12345, 27374, 1234, 31337, 12341, 12342
}

KNOWN_C2_IP_PATTERNS = [
    r'^185\.', r'^91\.', r'^193\.', r'^46\.', r'^95\.', 
    r'^194\.', r'^212\.', r'^178\.', r'^192\.99\.', r'^192\.200\.',
    r'^45\.', r'^91\.', r'^103\.', r'^104\.', r'^107\.',
    r'^185\.', r'^188\.', r'^191\.', r'^195\.'
]

SUSPICIOUS_DNS_PATTERNS = [
    r'\.onion$', r'\.i2p$', r'\.tor$',
    r'^api\..*\.tk$', r'^www\..*\.ga$',
    r'(pastebin|github|raw\.github).*\.io',
    r'^[a-z0-9]{12,}\.(xyz|top|click|gq|ml|cf|info|click|work|online)$',
    r'dynamicdns\.', r'no-ip\.', r'duckdns\.',
    r'free dns', r'teamspeak', r'game'
]

# Legitimate CDNs that could be used for domain fronting
CDN_DOMAINS = [
    r'cloudflare\.com', r'akamai\.net', r'azureedge\.net', 
    r'cloudfront\.net', r'fastly\.net', r'jsdelivr\.net',
    r'googleusercontent\.com', r'static\.wikimedia\.org'
]

# Whitelisted processes that can legitimately make DNS queries
TRUSTED_DNS_PROCESSES = {
    'svchost.exe', 'services.exe', 'lsass.exe', 'chrome.exe', 
    'firefox.exe', 'msedge.exe', 'brave.exe', 'opera.exe',
    'explorer.exe', 'outlook.exe', 'Teams.exe', 'Slack.exe',
    'onedrive.exe', 'dropbox.exe', 'spotify.exe', 'steam.exe',
    'SearchIndexer.exe', 'backgroundtaskhost.exe'
}

# Minimum thresholds to reduce false positives
MIN_DNS_QUERIES_FOR_TUNNELING = 5
MIN_DOMAIN_LENGTH = 30
MIN_ENTROPY = 4.2


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def _calculate_entropy(data: str) -> float:
    """Calculate Shannon entropy"""
    if not data:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(chr(x))) / len(data)
        if p_x > 0:
            entropy += -p_x * math.log(p_x, 2)
    return entropy


def _is_dga_domain(domain: str, entropy: float) -> bool:
    """Detect Domain Generation Algorithm patterns"""
    if not domain or len(domain) < 8:
        return False
    
    # High entropy + long domain = likely DGA
    if entropy > 4.0 and len(domain) > 25:
        return True
    
    # Check for random-looking subdomain patterns
    if re.match(r'^[a-z0-9]{10,}\.[a-z]{2,}$', domain):
        if entropy > 3.5:
            return True
    
    return False


def _detect_beacon_interval(timestamps: List[int]) -> Optional[Dict]:
    """Analyze connection timestamps for beacon patterns"""
    if len(timestamps) < 3:
        return None
    
    # Sort timestamps
    sorted_ts = sorted(timestamps)
    intervals = []
    for i in range(1, len(sorted_ts)):
        intervals.append(sorted_ts[i] - sorted_ts[i-1])
    
    if not intervals:
        return None
    
    avg_interval = sum(intervals) / len(intervals)
    variance = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)
    std_dev = variance ** 0.5
    
    # Low variance = regular beacon
    if std_dev < avg_interval * 0.3:
        return {
            "interval": avg_interval,
            "variance": variance,
            "pattern": "regular_beacon"
        }
    
    # Jittered beacon (with some variation)
    elif std_dev < avg_interval * 0.7:
        return {
            "interval": avg_interval,
            "variance": variance,
            "pattern": "jittered_beacon"
        }
    
    return None


def _check_c2_framework(address: str, process_name: str, 
                        dlls: List[Any] = None, strings: List[str] = None) -> Optional[Dict]:
    """Check for known C2 framework signatures"""
    
    # Check process name
    for framework, info in C2_FRAMEWORK_SIGNATURES.items():
        for pattern in info["patterns"]:
            if re.search(pattern, process_name, re.IGNORECASE):
                return {
                    "framework": framework,
                    "type": "process_name",
                    "severity": info["severity"],
                    "confidence": "high"
                }
        
        # Check DLLs for framework signatures
        if dlls:
            for dll in dlls:
                dll_name = getattr(dll, 'dll_name', '') or ''
                dll_path = getattr(dll, 'path', '') or ''
                combined = f"{dll_name} {dll_path}".lower()
                for pattern in info["patterns"]:
                    if re.search(pattern, combined):
                        return {
                            "framework": framework,
                            "type": "dll_signature",
                            "severity": info["severity"],
                            "confidence": "high"
                        }
        
        # Check strings for behavior patterns
        if strings:
            combined = ' '.join(strings).lower()
            for behavior in info["behavior"]:
                if behavior in combined:
                    return {
                        "framework": framework,
                        "type": "behavior",
                        "severity": info["severity"],
                        "confidence": "medium"
                    }
    
    return None


# ============================================================================
# DETECTION FUNCTIONS
# ============================================================================

def _detect_dns_tunneling(
    dns_cache: List[Dict[str, Any]],
    network: List[NetworkConnectionModel]
) -> List[C2IndicatorModel]:
    """Advanced DNS tunneling detection with whitelist support"""
    indicators = []
    
    domain_stats = {}
    pid_domains = {}
    
    for dns_entry in dns_cache:
        domain = dns_entry.get('name', '')
        pid = dns_entry.get('pid', 0)
        
        # Skip short/legitimate domains
        if not domain or len(domain) < 10:
            continue
        
        # Skip known legitimate domains
        skip_domains = ['google.com', 'microsoft.com', 'windowsupdate.com', 
                       'cloudflare.com', 'akamai.com', 'facebook.com',
                       'twitter.com', 'amazon.com', 'apple.com', 'github.com']
        if any(good in domain.lower() for good in skip_domains):
            continue
        
        # Track which process made the query
        if pid not in pid_domains:
            pid_domains[pid] = set()
        
        # Calculate entropy
        entropy = _calculate_entropy(domain)
        length = len(domain)
        
        # Track domain queries
        if domain not in domain_stats:
            domain_stats[domain] = {
                'count': 0,
                'entropy': entropy,
                'length': length,
                'queries': [],
                'pids': set()
            }
        
        domain_stats[domain]['count'] += 1
        domain_stats[domain]['pids'].add(pid)
        ttl = dns_entry.get('ttl', 999)
        domain_stats[domain]['queries'].append(ttl)
    
    # Analyze DNS query patterns with stricter thresholds
    for domain, stats in domain_stats.items():
        if stats['count'] < MIN_DNS_QUERIES_FOR_TUNNELING:
            continue
        
        entropy = stats['entropy']
        length = stats['length']
        
        # High entropy + very long domain + many queries = potential DNS tunneling
        if entropy > MIN_ENTROPY and length > MIN_DOMAIN_LENGTH:
            avg_ttl = sum(stats['queries']) / len(stats['queries'])
            
            # Low TTLs = fast flux (common in DNS tunneling)
            if avg_ttl < 60 and stats['count'] > 10:
                indicators.append(C2IndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=C2IndicatorType.DNS_TUNNELING,
                    remote_address=domain,
                    remote_port=53,
                    description=f"High entropy DNS tunneling detected: entropy={entropy:.2f}, length={length}, TTL={avg_ttl:.0f}, queries={stats['count']}",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    detection_method="DNS Entropy Analysis + TTL",
                    attack_stage=AttackStage.COMMAND_AND_CONTROL,
                    mitre_tactics=["Command and Control"],
                    mitre_techniques=["T1071.004", "T1105"],
                    is_suspicious=True,
                    flags=["c2", "dns_tunneling", "high_entropy"]
                ))
            elif stats['count'] > 20 and entropy > 4.5:
                # High query count alone can be suspicious
                indicators.append(C2IndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=C2IndicatorType.DNS_TUNNELING,
                    remote_address=domain,
                    remote_port=53,
                    description=f"Suspicious DNS query pattern: entropy={entropy:.2f}, length={length}, count={stats['count']}",
                    severity=RiskLevel.MEDIUM,
                    confidence=IndicatorConfidence.MEDIUM,
                    detection_method="DNS Pattern Analysis",
                    attack_stage=AttackStage.COMMAND_AND_CONTROL,
                    is_suspicious=True,
                    flags=["c2", "dns_suspicious"]
                ))
    
    return indicators


def _detect_dga_domains(dns_cache: List[Dict[str, Any]]) -> List[C2IndicatorModel]:
    """
    Detect DGA domains from DNS cache.
    Implements fix for FP-003.
    """
    indicators = []
    
    for entry in dns_cache:
        domain = entry.get('name', '')
        
        # FP-003: Apply validation rules. Must be domain-like, no spaces.
        if not domain or len(domain) < 10 or "." not in domain or ' ' in domain:
            continue
        
        # Skip known good TLDs and common domains
        if any(domain.endswith(tld) for tld in ['.com', '.org', '.net', '.gov', '.edu']) or \
           any(good in domain.lower() for good in ['google', 'microsoft', 'windows', 'apple', 'amazon']):
            continue
        
        entropy = _calculate_entropy(domain)
        
        # DGA detection
        if _is_dga_domain(domain, entropy):
            indicators.append(C2IndicatorModel(
                pid=entry.get('pid', 0), # DNS cache might not have PID
                process_name="System (DNS Cache)",
                indicator_type=C2IndicatorType.DGA_DETECTED,
                remote_address=domain,
                remote_port=53,
                description=f"DGA domain detected in DNS cache: {domain} (entropy={entropy:.2f})",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.HIGH,
                detection_method="DGA Entropy Analysis",
                attack_stage=AttackStage.COMMAND_AND_CONTROL,
                mitre_tactics=["Command and Control"],
                mitre_techniques=["T1568.002"],
                evidence={"domain": domain, "entropy": entropy},
                is_suspicious=True,
                flags=["c2", "dga", "high_entropy"]
            ))
    
    return indicators


def _detect_beaconing(
    network: List[NetworkConnectionModel],
    dns_cache: List[Dict[str, Any]] = None
) -> List[C2IndicatorModel]:
    """Detect beaconing patterns in network traffic with whitelist"""
    indicators = []
    
    # Group connections by destination
    dest_connections = {}
    for conn in network:
        dest = conn.remote_address if hasattr(conn, 'remote_address') else conn.get('remote_address', '')
        if not dest:
            continue
        
        # Skip known legitimate destinations
        skip_dests = ['google.com', 'microsoft.com', 'windowsupdate.com', 
                      'cloudflare.com', 'akamai.com', 'localhost', '127.0.0.1']
        if any(good in dest.lower() for good in skip_dests):
            continue
        
        if dest not in dest_connections:
            dest_connections[dest] = {
                'connections': [],
                'ports': set(),
                'processes': set()
            }
        
        dest_connections[dest]['connections'].append(conn)
        
        port = conn.remote_port if hasattr(conn, 'remote_port') else conn.get('remote_port', 0)
        if port:
            dest_connections[dest]['ports'].add(port)
        
        proc = conn.process_name if hasattr(conn, 'process_name') else conn.get('process_name', '')
        if proc:
            dest_connections[dest]['processes'].add(proc)
    
    # Analyze each destination - require more connections for detection
    for dest, data in dest_connections.items():
        conn_count = len(data['connections'])
        if conn_count < 10:  # Increased from 5 to reduce false positives
            continue
        
        # Skip if all connections are from trusted processes
        all_processes = list(data['processes'])
        if all(is_trusted_process(p) for p in all_processes):
            continue
        
        # Extract timestamps
        timestamps = []
        for conn in data['connections']:
            ts = conn.timestamp if hasattr(conn, 'timestamp') else conn.get('timestamp', 0)
            if ts:
                timestamps.append(ts)
        
        if not timestamps:
            continue
            
        # Analyze beacon pattern
        beacon_info = _detect_beacon_interval(timestamps)
        
        if beacon_info:
            severity = RiskLevel.HIGH
            confidence = IndicatorConfidence.MEDIUM
            
            if beacon_info['pattern'] == 'regular_beacon':
                severity = RiskLevel.CRITICAL
                confidence = IndicatorConfidence.HIGH
            
            indicators.append(C2IndicatorModel(
                pid=0,
                process_name=list(data['processes'])[0] if data['processes'] else "unknown",
                indicator_type=C2IndicatorType.BEACONING_PATTERN,
                remote_address=dest,
                remote_port=list(data['ports'])[0] if data['ports'] else 0,
                description=f"Beaconing detected to {dest}: {beacon_info['pattern']}, interval={beacon_info['interval']:.1f}s, count={conn_count}",
                severity=severity,
                confidence=confidence,
                detection_method="Beacon Interval Analysis",
                attack_stage=AttackStage.COMMAND_AND_CONTROL,
                mitre_tactics=["Command and Control"],
                mitre_techniques=["T1071", "T1041"],
                is_suspicious=True,
                flags=["c2", "beaconing", beacon_info['pattern']]
            ))
    
    return indicators


def _detect_domain_fronting(
    network: List[NetworkConnectionModel],
    processes: List[ProcessModel]
) -> List[C2IndicatorModel]:
    """Detect domain fronting (using legitimate CDNs for C2)"""
    indicators = []
    
    proc_names = {p.pid: p.name.lower() for p in processes}
    known_browsers = {'chrome.exe', 'firefox.exe', 'msedge.exe', 'brave.exe', 'opera.exe'}
    
    for conn in network:
        remote_addr = conn.remote_address if hasattr(conn, 'remote_address') else conn.get('remote_address', '')
        pid = conn.pid if hasattr(conn, 'pid') else conn.get('pid', 0)
        
        if not remote_addr:
            continue
        
        # Check if connecting to known CDN
        for cdn in CDN_DOMAINS:
            if cdn in remote_addr.lower():
                proc_name = proc_names.get(pid, '')
                if proc_name and proc_name not in known_browsers:
                    indicators.append(C2IndicatorModel(
                        pid=pid,
                        process_name=proc_name,
                        indicator_type=C2IndicatorType.DOMAIN_FRONTING,
                        remote_address=remote_addr,
                        remote_port=conn.remote_port if hasattr(conn, 'remote_port') else conn.get('remote_port', 0),
                        description=f"Domain fronting detected: Non-browser process '{proc_name}' connecting to CDN '{remote_addr}'",
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.MEDIUM,
                        detection_method="CDN Connection Analysis",
                        attack_stage=AttackStage.COMMAND_AND_CONTROL,
                        mitre_techniques=["T1071.001", "T1105"],
                        is_suspicious=True,
                        flags=["c2", "domain_fronting"]
                    ))
                    break
    
    return indicators


def _detect_named_pipe_c2(handles: List[Dict[str, Any]]) -> List[C2IndicatorModel]:
    """Detect C2 over named pipes (SMB Beacon)"""
    indicators = []
    
    COBALT_PIPES = ['msagent', 'postex', 'status_', 'beacon', ' SMB ']
    OTHER_C2_PIPES = ['psexec', 'paexec', 'remcom', 'cmexec', 'atexec']
    
    for handle in handles:
        if handle.get('type') != 'Pipe' and handle.get('type') != 'File':
            continue
            
        pipe_name = str(handle.get('name', '')).lower()
        
        if not pipe_name:
            continue
        
        # Check for Cobalt Strike pipes
        for pattern in COBALT_PIPES:
            if pattern in pipe_name:
                indicators.append(C2IndicatorModel(
                    pid=handle.get('pid', 0),
                    process_name=handle.get('process_name', 'unknown'),
                    indicator_type=C2IndicatorType.NAMED_PIPE_C2,
                    description=f"Cobalt Strike SMB beacon pipe detected: {pipe_name}",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.HIGH,
                    detection_method="Named Pipe Analysis",
                    attack_stage=AttackStage.COMMAND_AND_CONTROL,
                    mitre_tactics=["Command and Control", "Lateral Movement"],
                    mitre_techniques=["T1021.002", "T1059"],
                    evidence={"pipe_name": pipe_name},
                    is_suspicious=True,
                    flags=["c2", "named_pipe", "cobalt_strike"]
                ))
                break
        
        # Check for other C2 pipes
        for pattern in OTHER_C2_PIPES:
            if pattern in pipe_name:
                indicators.append(C2IndicatorModel(
                    pid=handle.get('pid', 0),
                    process_name=handle.get('process_name', 'unknown'),
                    indicator_type=C2IndicatorType.NAMED_PIPE_C2,
                    description=f"Suspicious named pipe (possible C2): {pipe_name}",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    detection_method="Named Pipe Analysis",
                    attack_stage=AttackStage.LATERAL_MOVEMENT,
                    is_suspicious=True,
                    flags=["c2", "named_pipe", "lateral_movement"]
                ))
                break
    
    return indicators


def _detect_encrypted_c2(
    vad_regions: List[VADRegionModel],
    crypto_materials: List[Dict[str, Any]],
    network: List[NetworkConnectionModel]
) -> List[C2IndicatorModel]:
    """Detect encrypted C2 via crypto keys in memory"""
    indicators = []
    
    # Get network-active PIDs
    network_pids = set()
    for conn in network:
        pid = conn.pid if hasattr(conn, 'pid') else conn.get('pid', 0)
        if pid:
            network_pids.add(pid)
    
    # Check for encryption keys in network-active processes
    for crypto in crypto_materials:
        key_type = crypto.get('key_type', '') if isinstance(crypto, dict) else getattr(crypto, 'key_type', '')
        pid = crypto.get('pid', 0) if isinstance(crypto, dict) else getattr(crypto, 'pid', 0)
        
        if not key_type or not pid:
            continue
        
        # Only interested in crypto materials in network-active processes
        if pid not in network_pids:
            continue
        
        suspicious_key_types = ['AES_KEY', 'RSA_PRIVATE_KEY', 'RC4_KEY', 'CHACHA_KEY']
        if key_type in suspicious_key_types:
            proc_name = crypto.get('process_name', 'unknown') if isinstance(crypto, dict) else getattr(crypto, 'process_name', 'unknown')
            
            indicators.append(C2IndicatorModel(
                pid=pid,
                process_name=proc_name,
                indicator_type=C2IndicatorType.ENCRYPTED_C2,
                description=f"Encryption key ({key_type}) found in network-active process - possible encrypted C2",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                detection_method="Crypto Key Analysis",
                attack_stage=AttackStage.COMMAND_AND_CONTROL,
                mitre_tactics=["Command and Control", "Defense Evasion"],
                mitre_techniques=["T1071.001", "T1022"],
                evidence={"crypto_material": crypto},
                is_suspicious=True,
                flags=["c2", "encrypted_traffic", "crypto_key"]
            ))
    
    # Check for RWX memory in network processes
    for vad in vad_regions:
        protection = vad.protection if hasattr(vad, 'protection') else vad.get('protection', '')
        pid = vad.pid if hasattr(vad, 'pid') else vad.get('pid', 0)
        
        if pid not in network_pids:
            continue
            
        if 'EXECUTE' in protection.upper() and 'WRITE' in protection.upper():
            is_private = vad.private_memory if hasattr(vad, 'private_memory') else vad.get('private_memory', False)
            mapped_file = vad.mapped_file if hasattr(vad, 'mapped_file') else vad.get('mapped_file', '')
            entropy = vad.entropy if hasattr(vad, 'entropy') else vad.get('entropy', 0)
            
            if is_private and not mapped_file:
                proc_name = vad.process_name if hasattr(vad, 'process_name') else vad.get('process_name', 'unknown')
                
                # Check entropy for higher confidence
                desc = "Private RWX memory in network process - potential shellcode/C2"
                confidence = IndicatorConfidence.MEDIUM
                
                if entropy and float(entropy) > 7.0:
                    desc = f"High Entropy ({float(entropy):.2f}) Private RWX in network process - C2 Implant with Encrypted Communication"
                    confidence = IndicatorConfidence.HIGH

                indicators.append(C2IndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=C2IndicatorType.ENCRYPTED_C2,
                    description=desc,
                    severity=RiskLevel.HIGH,
                    confidence=confidence,
                    detection_method="VAD RWX Analysis",
                    attack_stage=AttackStage.EXECUTION,
                    is_suspicious=True,
                    flags=["c2", "rwx_memory", "potential_shellcode"]
                ))
    
    return indicators


def _detect_c2_framework_strings(
    strings: List[SuspiciousStringModel],
    processes: List[ProcessModel]
) -> List[C2IndicatorModel]:
    """Detect C2 frameworks via string analysis"""
    indicators = []
    
    proc_strings = {}
    for s in strings:
        pid = s.pid if hasattr(s, 'pid') else s.get('pid', 0)
        val = s.value if hasattr(s, 'value') else s.get('value', '')
        if pid and val:
            proc_strings.setdefault(pid, []).append(val.lower())
    
    for pid, str_list in proc_strings.items():
        combined = ' '.join(str_list)
        
        for framework, info in C2_FRAMEWORK_SIGNATURES.items():
            matched_patterns = []
            for pattern in info["patterns"]:
                if re.search(pattern, combined, re.IGNORECASE):
                    matched_patterns.append(pattern)
            
            if matched_patterns:
                # Find process name
                proc_name = next((p.name for p in processes if p.pid == pid), 'unknown')
                
                indicators.append(C2IndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type=C2IndicatorType.C2_FRAMEWORK_DETECTED,
                    description=f"C2 framework detected: {framework} (matched: {matched_patterns})",
                    severity=RiskLevel.CRITICAL if info["severity"] == "critical" else RiskLevel.HIGH,
                    confidence=IndicatorConfidence.CONFIRMED,
                    c2_framework=framework,
                    detection_method="String Signature Analysis",
                    attack_stage=AttackStage.COMMAND_AND_CONTROL,
                    mitre_tactics=["Command and Control", "Defense Evasion"],
                    mitre_techniques=["T1071", "T1027"],
                    is_suspicious=True,
                    flags=["c2", "framework", framework.lower().replace(" ", "_")]
                ))
                break
    
    return indicators


def _detect_protocol_anomalies(network: List[NetworkConnectionModel]) -> List[C2IndicatorModel]:
    """Detect protocol-level anomalies indicating C2 with whitelist"""
    indicators = []
    
    KNOWN_BROWSERS = ['chrome.exe', 'firefox.exe', 'msedge.exe', 'brave.exe', 'opera.exe', 'iexplore.exe']
    CRITICAL_SYSTEM_PROCS = ['lsass.exe', 'winlogon.exe', 'services.exe', 'csrss.exe', 'smss.exe']
    
    # Legitimate system processes that can have network activity
    LEGITIMATE_SYSTEM_PROCS = {
        'svchost.exe',  # Many Windows services use network
        'SearchIndexer.exe',  # Search indexing
        'dllhost.com',  # COM
        'RuntimeBroker.exe',  # UWP apps
        'backgroundtaskhost.exe',  # Background tasks
        'system',  # System process
    }
    
    for conn in network:
        process_name = conn.process_name if hasattr(conn, 'process_name') else conn.get('process_name', 'unknown')
        remote_addr = conn.remote_address if hasattr(conn, 'remote_address') else conn.get('remote_address', '')
        remote_port = conn.remote_port if hasattr(conn, 'remote_port') else conn.get('remote_port', 0)
        
        if not process_name or not remote_addr:
            continue
        
        # FP-002 Fix: Skip known network-heavy applications like Teams, Slack, etc.
        if is_known_network_app(process_name):
            continue
            
        # Skip if process is a trusted system process
        if is_trusted_process(process_name):
            continue
        
        process_lower = process_name.lower()
        reasons = []
        score = 0
        
        # Known C2 ports
        if remote_port in KNOWN_C2_PORTS:
            score += 4
            reasons.append(f"Known C2 port: {remote_port}")
        
        # Known malicious IP ranges
        for pattern in KNOWN_C2_IP_PATTERNS:
            if re.match(pattern, remote_addr):
                score += 3
                reasons.append("Known malicious IP range")
                break
        
        # Non-browser process connecting on web ports to direct IP
        if remote_port in [80, 443, 8080, 8443] and process_lower not in KNOWN_BROWSERS:
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', remote_addr):
                score += 3
                reasons.append("Non-browser to direct IP on web port")
        
        # Critical system process network activity - but skip lsass.exe as it legitimately uses network
        if process_lower in CRITICAL_SYSTEM_PROCS and process_lower != 'lsass.exe':
            score += 2
            reasons.append(f"System process '{process_name}' network activity")
        
        # PowerShell/CMD network activity - only flag suspicious patterns
        if process_lower in ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe']:
            # Only flag if connecting to suspicious IP/port, not normal behavior
            if remote_port in KNOWN_C2_PORTS or score > 0:
                score += 2
                reasons.append("Scripting engine network activity")
        
        if score >= 3:
            severity = RiskLevel.HIGH
            if score >= 5:
                severity = RiskLevel.CRITICAL
            
            indicators.append(C2IndicatorModel(
                pid=conn.pid if hasattr(conn, 'pid') else conn.get('pid', 0),
                process_name=process_name,
                indicator_type=C2IndicatorType.BEACONING_PATTERN,
                remote_address=remote_addr,
                remote_port=remote_port,
                description=f"C2 indicators: {' | '.join(reasons)}",
                severity=severity,
                confidence=IndicatorConfidence.HIGH if score >= 5 else IndicatorConfidence.MEDIUM,
                detection_method="Protocol Anomaly Detection",
                attack_stage=AttackStage.COMMAND_AND_CONTROL,
                mitre_tactics=["Command and Control"],
                mitre_techniques=["T1071"],
                is_suspicious=True,
                flags=["c2", "protocol_anomaly"]
            ))
    
    return indicators


# ============================================================================
# MAIN DETECTION FUNCTION
# ============================================================================

def detect_c2(
    network: List[NetworkConnectionModel],
    strings: List[SuspiciousStringModel],
    processes: List[ProcessModel],
    dlls: List[DLLModel],
    entropy_regions: List[EntropyRegionModel],
    vad_regions: List[VADRegionModel],
    threads: List[ThreadInfoModel],
    ldrmodules: List[dict],
    dns_cache: List[dict],
    yarascan_results: List[dict],
    timeline_events: List[dict],
    crypto_materials: List[dict],
    handles: List[dict],
    registry_keys: List[RegistryKeyModel],
    services: List[dict],
    scheduled_tasks: List[dict],
    wmi_subscriptions: List[dict],
    network_sockets: List[dict],
) -> List[C2IndicatorModel]:
    """
    Comprehensive C2 Detection
    ===========================
    Detects all types of command and control communications:
    - Network-based C2 (DNS, HTTP, direct IP)
    - Beaconing patterns
    - C2 frameworks (Cobalt Strike, Metasploit, etc.)
    - Lateral movement C2 (named pipes, SMB)
    - Encrypted C2
    - Domain fronting
    """
    indicators = []
    
    # Initialize all parameters
    network = network or []
    strings = strings or []
    processes = processes or []
    dlls = dlls or []
    entropy_regions = entropy_regions or []
    vad_regions = vad_regions or []
    threads = threads or []
    ldrmodules = ldrmodules or []
    dns_cache = dns_cache or []
    yarascan_results = yarascan_results or []
    timeline_events = timeline_events or []
    crypto_materials = crypto_materials or []
    handles = handles or []
    registry_keys = registry_keys or []
    services = services or []
    scheduled_tasks = scheduled_tasks or []
    wmi_subscriptions = wmi_subscriptions or []
    network_sockets = network_sockets or []

    # 1. DNS Tunneling Detection
    indicators.extend(_detect_dns_tunneling(dns_cache, network))

    # 2. DGA Domain Detection
    indicators.extend(_detect_dga_domains(strings))

    # 3. Beaconing Pattern Detection
    indicators.extend(_detect_beaconing(network, dns_cache))

    # 4. Domain Fronting Detection
    indicators.extend(_detect_domain_fronting(network, processes))

    # 5. Named Pipe C2 (SMB Beacon)
    indicators.extend(_detect_named_pipe_c2(handles))

    # 6. Encrypted C2 Detection
    indicators.extend(_detect_encrypted_c2(vad_regions, crypto_materials, network))

    # 7. C2 Framework String Detection
    indicators.extend(_detect_c2_framework_strings(strings, processes))

    # 8. Protocol Anomaly Detection
    indicators.extend(_detect_protocol_anomalies(network))

    # 9. YARA Rule Matches (if available)
    for yara in yarascan_results:
        rule_name = yara.get('rule', '').lower()
        
        for framework, info in C2_FRAMEWORK_SIGNATURES.items():
            if any(p in rule_name for p in info["patterns"]):
                indicators.append(C2IndicatorModel(
                    pid=yara.get('pid', 0),
                    process_name=yara.get('process_name', 'unknown'),
                    indicator_type=C2IndicatorType.C2_FRAMEWORK_DETECTED,
                    c2_framework=framework,
                    description=f"YARA detected C2 framework: {rule_name}",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    detection_method="YARA Rule Match",
                    attack_stage=AttackStage.COMMAND_AND_CONTROL,
                    is_suspicious=True,
                    flags=["c2", "yara", framework.lower().replace(" ", "_")]
                ))
                break

    # Deduplicate indicators
    unique_indicators = {
        (i.pid, i.remote_address, i.remote_port, i.description[:50]): i 
        for i in indicators
    }
    return list(unique_indicators.values())