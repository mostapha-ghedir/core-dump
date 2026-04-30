# backend/forensics_engine/detectors/credential_detector.py
"""
Advanced Credential Theft Detector
==================================
Detects attempts to dump credentials from LSASS, access sensitive hives,
or use known credential dumping tools.

Detection Techniques:
1. LSASS Access (Handles with specific rights)
2. Known Tools (Mimikatz, ProcDump, Comsvcs.dll)
3. Sensitive Files (SAM, SECURITY, ntds.dit)
4. Suspicious Strings (sekurlsa, logonpasswords)
"""

import re
from typing import List, Dict, Any
from backend.forensics_engine.detectors.Detector import (
    MalwareIndicator, IndicatorType, IndicatorSeverity
)
from backend.forensics_engine.detectors.whitelist import is_trusted_process

class CredentialTheftDetector:
    """
    Specialized detector for Credential Dumping and Access
    """
    
    SUSPICIOUS_CMD_PATTERNS = [
        (r'comsvcs\.dll.*minidump', "Comsvcs LSASS Dump"),
        (r'procdump.*lsass', "ProcDump LSASS Dump"),
        (r'mimikatz', "Mimikatz Usage"),
        (r'sekurlsa::logonpasswords', "Mimikatz Command"),
        (r'lsadump::sam', "Mimikatz SAM Dump"),
        (r'vault::cred', "Mimikatz Vault Dump"),
        (r'rpc::bdr', "BadRabbit/Mimikatz"),
        (r'ntdsutil.*ac.*inm.*ifm', "NTDS.dit Dump"),
        (r'reg.*save.*hklm\\sam', "Registry SAM Save"),
        (r'reg.*save.*hklm\\system', "Registry SYSTEM Save"),
        (r'sqldump', "SQL Credential Dump"),
        (r'vaultcmd', "Windows Vault Access"),
    ]

    SUSPICIOUS_STRINGS = [
        r'sekurlsa', r'logonpasswords', r'lsadump', 
        r'tspkg', r'wdigest', r'kerberos', r'livessp'
    ]

    def detect(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        indicators = []
        
        processes = data.get('processes', [])
        strings = data.get('suspicious_strings', [])
        files = data.get('filescan', [])
        handles = data.get('handles', [])
        registry = data.get('registry', [])

        # 1. Check Process Command Lines
        for proc in processes:
            pid = proc.get('pid') if isinstance(proc, dict) else proc.pid
            name = proc.get('name', '') if isinstance(proc, dict) else proc.name
            cmdline = proc.get('command_line', '') if isinstance(proc, dict) else (proc.command_line or '')
            
            if not cmdline: continue
            
            for pattern, desc in self.SUSPICIOUS_CMD_PATTERNS:
                if re.search(pattern, cmdline, re.IGNORECASE):
                    indicators.append({
                        "indicator_type": "credential_theft",
                        "description": f"Credential dumping command detected: {desc}",
                        "process_name": name,
                        "pid": pid,
                        "severity": "critical",
                        "details": {"command": cmdline}
                    })

        # 2. Check Suspicious Strings in Memory
        # Group strings by PID
        proc_strings = {}
        for s in strings:
            val = s.get('value', '') if isinstance(s, dict) else s.value
            pid = s.get('pid') if isinstance(s, dict) else s.pid
            if pid and val:
                proc_strings.setdefault(pid, []).append(val)

        for pid, str_list in proc_strings.items():
            combined = ' '.join(str_list).lower()
            # Mimikatz-specific keywords
            if 'sekurlsa' in combined and 'logonpasswords' in combined:
                # Find process name
                proc_name = next((p.get('name') if isinstance(p, dict) else p.name for p in processes if (p.get('pid') if isinstance(p, dict) else p.pid) == pid), "unknown")
                indicators.append({
                    "indicator_type": "credential_theft",
                    "description": "Mimikatz artifacts found in process memory",
                    "process_name": proc_name,
                    "pid": pid,
                    "severity": "critical",
                    "details": {"strings": "sekurlsa + logonpasswords"}
                })

        # 3. Check Filescan for Dump Files
        for f in files:
            name = f.get('name', '').lower()
            if 'lsass.dmp' in name or ('hsperfdata' not in name and name.endswith('.dmp')):
                # Filter out some legit dumps (e.g. WER) if path is standard, but lsass.dmp is always susp
                if 'lsass.dmp' in name:
                    indicators.append({
                        "indicator_type": "credential_theft",
                        "description": f"LSASS dump file detected on disk: {name}",
                        "process_name": "System",
                        "pid": 0,
                        "severity": "high",
                        "details": {"file": name}
                    })

        # 4. Check Handles to Sensitive Files (SAM/SYSTEM)
        # Note: Handle detector already does LSASS handle check, we focus on files here
        for h in handles:
            h_name = str(h.get('name', '')).lower()
            h_type = h.get('type', '')
            pid = h.get('pid')
            
            if h_type == 'File':
                if any(x in h_name for x in [r'\windows\system32\config\sam', r'\windows\system32\config\system', 'ntds.dit']):
                    # Check if process is trusted
                    proc_name = next((p.get('name') if isinstance(p, dict) else p.name for p in processes if (p.get('pid') if isinstance(p, dict) else p.pid) == pid), "unknown")
                    if not is_trusted_process(proc_name):
                        indicators.append({
                            "indicator_type": "credential_theft",
                            "description": f"Process accessed sensitive registry hive file: {h_name}",
                            "process_name": proc_name,
                            "pid": pid,
                            "severity": "critical",
                            "details": {"handle": h_name}
                        })

        # 5. Check Registry for LSA Secrets Access
        for reg in registry:
            path = reg.get('path', '').lower()
            if 'security\\policy\\secrets' in path:
                indicators.append({
                    "indicator_type": "credential_theft",
                    "description": f"Access to LSA Secrets registry key detected: {path}",
                    "process_name": "Unknown",
                    "pid": 0,
                    "severity": "critical",
                    "details": {"registry_key": path}
                })

        # 6. Check for NTLM Hashes in Memory (Basic Pattern)
        ntlm_hash_pattern = re.compile(r'\b[0-9a-fA-F]{32}\b')
        for pid, str_list in proc_strings.items():
            for s in str_list:
                # Context check: typical NTLM hash dump output format often includes "NTLM" or "::"
                if ntlm_hash_pattern.search(s) and ("NTLM" in s or "::" in s):
                    proc_name = next((p.get('name') if isinstance(p, dict) else p.name for p in processes if (p.get('pid') if isinstance(p, dict) else p.pid) == pid), "unknown")
                    indicators.append({
                        "indicator_type": "credential_theft",
                        "description": "Potential NTLM hash found in process memory",
                        "process_name": proc_name,
                        "pid": pid,
                        "severity": "high",
                        "details": {"pattern": s[:50]}
                    })

        return indicators