"""
Feature Extraction Module
=========================
Extracts features from analysis data for ML processing.

This module converts raw analysis data into numerical features
that can be used by ML models.
"""

import math
import re
from typing import List, Dict, Any, Optional
from collections import Counter

from .schemas import AIFeature, AIFeatures


class FeatureExtractor:
    """
    Extracts numerical features from memory forensics data.
    
    Features are categorized into:
    - Process features
    - Network features
    - Memory features
    - Behavioral features
    """
    
    # Suspicious process names
    SUSPICIOUS_PROCESS_PATTERNS = [
        r"^(powershell|cmd|powershell_ise)\.exe$",
        r"^(wscript|cscript)\.exe$",
        r"^(rundll32|regsvr32|msiexec)\.exe$",
        r"^(certutil|bitsadmin|nslookup)\.exe$",
        r"^(mimikatz|passworddump|procdump)\.exe$",
        r"^(metasploit|cobalt|empire|pozdraw)\.exe$",
        r"^(svchost|lsass|smss|csrss)\.exe$",
        r"^(spoolsv|searchindexer)\.exe$",
    ]
    
    # Suspicious network patterns
    SUSPICIOUS_PORTS = [4444, 8080, 8443, 31337, 1337, 6667, 5555, 8888]
    SUSPICIOUS_DOMAINS = [
        r"\.tk$", r"\.ml$", r"\.ga$", r"\.cf$", r"\.gq$",  # Free TLDs
        r"^http://", r"^ftp://",  # Non-HTTPS
    ]
    
    # High entropy indicators
    HIGH_ENTROPY_THRESHOLD = 7.0
    SUSPICIOUS_ENTROPY_THRESHOLD = 7.5
    
    def __init__(self):
        self.compiled_patterns = [
            re.compile(p, re.IGNORECASE) for p in self.SUSPICIOUS_PROCESS_PATTERNS
        ]
    
    def extract_all(self, analysis_data: Dict[str, Any]) -> AIFeatures:
        """
        Extract all features from analysis data.
        
        Args:
            analysis_data: Dictionary containing analysis results
            
        Returns:
            AIFeatures object with all extracted features
        """
        features = AIFeatures()
        
        # Extract process features
        if "processes" in analysis_data:
            features.process_features = self.extract_process_features(
                analysis_data["processes"]
            )
        
        # Extract network features
        if "network" in analysis_data:
            features.network_features = self.extract_network_features(
                analysis_data["network"]
            )
        
        # Extract memory features
        if "entropy_regions" in analysis_data:
            features.memory_features = self.extract_memory_features(
                analysis_data["entropy_regions"]
            )
        
        # Extract behavioral features
        features.behavioral_features = self.extract_behavioral_features(
            analysis_data
        )
        
        return features
    
    def extract_process_features(self, processes: List[Dict[str, Any]]) -> List[AIFeature]:
        """Extract features from process list"""
        features = []
        
        if not processes:
            return features
        
        total_processes = len(processes)
        features.append(AIFeature(
            name="total_processes",
            value=float(total_processes),
            description="Total number of processes"
        ))
        
        # Count suspicious processes
        suspicious_count = 0
        hidden_count = 0
        system_process_count = 0
        
        suspicious_pids = set()
        
        for proc in processes:
            name = (proc.get("name") or "").lower()
            pid = proc.get("pid", 0)
            
            # Check for suspicious process names
            for pattern in self.compiled_patterns:
                if pattern.match(name):
                    suspicious_count += 1
                    suspicious_pids.add(pid)
                    break
            
            # Check for suspicious command lines
            cmdline = (proc.get("command_line") or "").lower()
            if any(kw in cmdline for kw in ["-enc", "-encodedcommand", "-e ", "-nop", "-w hidden"]):
                suspicious_count += 1
                suspicious_pids.add(pid)
            
            # Check for system processes with unusual paths
            if name in ["svchost.exe", "lsass.exe", "smss.exe", "csrss.exe"]:
                path = (proc.get("path") or "").lower()
                if path and "windows\\system32" not in path:
                    suspicious_count += 1
                    suspicious_pids.add(pid)
        
        # Calculate process ratios
        if total_processes > 0:
            features.append(AIFeature(
                name="suspicious_process_ratio",
                value=suspicious_count / total_processes,
                weight=2.0,
                description="Ratio of suspicious processes"
            ))
        
        features.append(AIFeature(
            name="suspicious_process_count",
            value=float(suspicious_count),
            weight=1.5,
            description="Count of suspicious processes"
        ))
        
        features.append(AIFeature(
            name="suspicious_pids",
            value=float(len(suspicious_pids)),
            weight=2.0,
            description="Number of suspicious PIDs"
        ))
        
        # Check for parent-child anomalies
        ppids = [p.get("ppid", 0) for p in processes]
        pids = [p.get("pid", 0) for p in processes]
        
        orphaned_count = sum(1 for ppid in ppids if ppid not in pids and ppid != 0)
        
        features.append(AIFeature(
            name="orphaned_processes",
            value=float(orphaned_count),
            weight=1.5,
            description="Processes with non-existent parent"
        ))
        
        return features
    
    def extract_network_features(self, network_data: List[Dict[str, Any]]) -> List[AIFeature]:
        """Extract features from network connections"""
        features = []
        
        if not network_data:
            return features
        
        total_connections = len(network_data)
        features.append(AIFeature(
            name="total_connections",
            value=float(total_connections),
            description="Total network connections"
        ))
        
        suspicious_count = 0
        external_count = 0
        listening_count = 0
        
        for conn in network_data:
            # Check for suspicious ports
            port = conn.get("remote_port", 0)
            if port in self.SUSPICIOUS_PORTS:
                suspicious_count += 1
            
            # Check for external connections
            remote_addr = conn.get("remote_address", "")
            if remote_addr and not remote_addr.startswith(("10.", "192.168.", "172.", "127.")):
                external_count += 1
            
            # Check for listening ports
            if (conn.get("state") or "").lower() == "listening":
                listening_count += 1
        
        features.append(AIFeature(
            name="suspicious_connections",
            value=float(suspicious_count),
            weight=2.0,
            description="Connections to suspicious ports"
        ))
        
        features.append(AIFeature(
            name="external_connections",
            value=float(external_count),
            weight=1.5,
            description="Connections to external addresses"
        ))
        
        features.append(AIFeature(
            name="listening_ports",
            value=float(listening_count),
            weight=1.0,
            description="Number of listening ports"
        ))
        
        return features
    
    def extract_memory_features(self, entropy_regions: List[Dict[str, Any]]) -> List[AIFeature]:
        """Extract features from memory entropy regions"""
        features = []
        
        if not entropy_regions:
            return features
        
        high_entropy_count = 0
        total_entropy = 0.0
        max_entropy = 0.0
        
        for region in entropy_regions:
            entropy = region.get("entropy", 0.0)
            total_entropy += entropy
            
            if entropy > self.HIGH_ENTROPY_THRESHOLD:
                high_entropy_count += 1
            
            if entropy > max_entropy:
                max_entropy = entropy
        
        avg_entropy = total_entropy / len(entropy_regions) if entropy_regions else 0
        
        features.append(AIFeature(
            name="high_entropy_regions",
            value=float(high_entropy_count),
            weight=2.0,
            description="Regions with high entropy (possible encryption/packing)"
        ))
        
        features.append(AIFeature(
            name="average_entropy",
            value=avg_entropy,
            weight=1.5,
            description="Average entropy across all regions"
        ))
        
        features.append(AIFeature(
            name="max_entropy",
            value=max_entropy,
            weight=2.0,
            description="Maximum entropy detected"
        ))
        
        return features
    
    def extract_behavioral_features(self, data: Dict[str, Any]) -> List[AIFeature]:
        """Extract behavioral features from various data sources"""
        features = []
        
        # Check for encoded/obfuscated strings
        if "strings" in data:
            strings = data.get("strings", [])
            encoded_count = sum(
                1 for s in strings 
                if self._is_encoded_string(s)
            )
            
            features.append(AIFeature(
                name="encoded_strings",
                value=float(encoded_count),
                weight=1.5,
                description="Count of encoded/obfuscated strings"
            ))
        
        # Check for DLLs
        if "dlls" in data:
            dlls = data.get("dlls", [])
            
            suspicious_dll_count = sum(
                1 for dll in dlls 
                if self._is_suspicious_dll(dll.get("name", ""))
            )
            
            features.append(AIFeature(
                name="suspicious_dlls",
                value=float(suspicious_dll_count),
                weight=1.5,
                description="Count of suspicious DLLs"
            ))
        
        # Check for indicators from detectors
        if "indicators" in data:
            indicators = data.get("indicators", [])
            
            critical_count = sum(
                1 for ind in indicators 
                if ind.get("severity") == "critical"
            )
            
            high_count = sum(
                1 for ind in indicators 
                if ind.get("severity") == "high"
            )
            
            features.append(AIFeature(
                name="critical_indicators",
                value=float(critical_count),
                weight=3.0,
                description="Count of critical indicators"
            ))
            
            features.append(AIFeature(
                name="high_indicators",
                value=float(high_count),
                weight=2.0,
                description="Count of high severity indicators"
            ))
        
        return features
    
    def _is_encoded_string(self, s: str) -> bool:
        """Check if a string appears to be encoded"""
        if not s or len(s) < 10:
            return False
        
        # Check for base64 patterns
        if re.match(r'^[A-Za-z0-9+/]+=*$', s) and len(s) >= 16:
            return True
        
        # Check for hex patterns
        if re.match(r'^[0-9A-Fa-f]+$', s) and len(s) >= 16:
            return True
        
        return False
    
    def _is_suspicious_dll(self, dll_name: str) -> bool:
        """Check if a DLL is suspicious"""
        if not dll_name:
            return False
            
        dll_lower = dll_name.lower()
        
        suspicious_dlls = [
            "mimikatz", "pwdump", "procdump", "lsadump",
            "winhttp", "wininet", "urlmon", "ws2_32",
            "ntdll", "kernel32"  # Check for hooked versions
        ]
        
        return any(susp in dll_lower for s in suspicious_dlls)
    
    def get_feature_vector(self, features: AIFeatures) -> List[float]:
        """
        Convert features to a numerical vector for ML models.
        
        Args:
            features: AIFeatures object
            
        Returns:
            List of numerical feature values
        """
        vector = []
        
        # Process features
        for f in features.process_features:
            vector.append(f.value * f.weight)
        
        # Network features
        for f in features.network_features:
            vector.append(f.value * f.weight)
        
        # Memory features
        for f in features.memory_features:
            vector.append(f.value * f.weight)
        
        # Behavioral features
        for f in features.behavioral_features:
            vector.append(f.value * f.weight)
        
        return vector

    # ═══════════════════════════════════════════════════════════════════
    # NEW PHASE 2 FEATURE EXTRACTION METHODS
    # ═══════════════════════════════════════════════════════════════════

    def extract_vad_features(self, vad_regions: List[Dict[str, Any]]) -> List[AIFeature]:
        """Extract features from VAD regions"""
        features = []
        
        if not vad_regions:
            return features
        
        rwx_count = 0
        private_count = 0
        total_regions = len(vad_regions)
        
        for vad in vad_regions:
            protection = vad.get('protection', '').upper()
            if 'EXECUTE' in protection and 'WRITE' in protection:
                rwx_count += 1
            if vad.get('private_memory', False):
                private_count += 1
        
        features.append(AIFeature(
            name="vad_rwx_count",
            value=float(rwx_count),
            weight=2.5,
            description="Count of RWX VAD regions (suspicious)"
        ))
        
        features.append(AIFeature(
            name="vad_private_count",
            value=float(private_count),
            weight=1.5,
            description="Count of private VAD regions"
        ))
        
        return features
    
    def extract_thread_features(self, threads: List[Dict[str, Any]]) -> List[AIFeature]:
        """Extract features from thread information"""
        features = []
        
        if not threads:
            return features
        
        # Count threads per process
        thread_count_by_pid = {}
        for thread in threads:
            pid = thread.get('pid', 0)
            thread_count_by_pid[pid] = thread_count_by_pid.get(pid, 0) + 1
        
        max_threads = max(thread_count_by_pid.values()) if thread_count_by_pid else 0
        
        features.append(AIFeature(
            name="max_threads_per_process",
            value=float(max_threads),
            weight=1.5,
            description="Maximum thread count in any single process"
        ))
        
        features.append(AIFeature(
            name="total_threads",
            value=float(len(threads)),
            weight=1.0,
            description="Total number of threads"
        ))
        
        return features
    
    def extract_hidden_process_features(self, psscan: List[Dict[str, Any]], 
                                       pslist: List[Dict[str, Any]]) -> List[AIFeature]:
        """Extract features for hidden process detection (DKOM)"""
        features = []
        
        if not psscan:
            return features
        
        # Get PIDs from pslist
        pslist_pids = {p.get('pid') for p in pslist if p.get('pid')}
        
        # Find hidden processes
        hidden_count = 0
        for proc in psscan:
            if proc.get('pid') not in pslist_pids:
                hidden_count += 1
        
        features.append(AIFeature(
            name="hidden_processes",
            value=float(hidden_count),
            weight=3.0,
            description="Number of hidden processes (DKOM)"
        ))
        
        return features
    
    def extract_persistence_features(self, autoruns: List[Dict],
                                   scheduled_tasks: List[Dict],
                                   wmi_subs: List[Dict]) -> List[AIFeature]:
        """Extract features for persistence mechanisms"""
        features = []
        
        autorun_count = len(autoruns)
        task_count = len(scheduled_tasks)
        wmi_count = len(wmi_subs)
        
        features.append(AIFeature(
            name="autorun_count",
            value=float(autorun_count),
            weight=2.0,
            description="Number of autorun entries"
        ))
        
        features.append(AIFeature(
            name="scheduled_task_count",
            value=float(task_count),
            weight=2.0,
            description="Number of scheduled tasks"
        ))
        
        features.append(AIFeature(
            name="wmi_subscription_count",
            value=float(wmi_count),
            weight=2.5,
            description="Number of WMI subscriptions (fileless persistence)"
        ))
        
        return features
    
    def extract_timeline_features(self, timeline: List[Dict[str, Any]]) -> List[AIFeature]:
        """Extract features from timeline events"""
        features = []
        
        if not timeline:
            return features
        
        # Count event types
        event_types = Counter()
        for event in timeline:
            event_types[event.get('event_type', 'unknown')] += 1
        
        # Suspicious event counts
        suspicious_events = (
            event_types.get('hidden_process_detected', 0) +
            event_types.get('network_connection', 0) +
            event_types.get('registry_persistence', 0)
        )
        
        features.append(AIFeature(
            name="total_timeline_events",
            value=float(len(timeline)),
            weight=1.0,
            description="Total timeline events"
        ))
        
        features.append(AIFeature(
            name="suspicious_timeline_events",
            value=float(suspicious_events),
            weight=2.0,
            description="Count of suspicious timeline events"
        ))
        
        return features
    
    def extract_crypto_features(self, crypto_materials: List[Dict[str, Any]]) -> List[AIFeature]:
        """Extract features from crypto materials"""
        features = []
        
        if not crypto_materials:
            return features
        
        password_count = 0
        api_key_count = 0
        private_key_count = 0
        
        for material in crypto_materials:
            m_type = material.get('material_type', '')
            if 'PASSWORD' in m_type:
                password_count += 1
            elif 'API' in m_type:
                api_key_count += 1
            elif 'PRIVATE' in m_type or 'KEY' in m_type:
                private_key_count += 1
        
        features.append(AIFeature(
            name="password_count",
            value=float(password_count),
            weight=3.0,
            description="Passwords found in memory"
        ))
        
        features.append(AIFeature(
            name="api_key_count",
            value=float(api_key_count),
            weight=2.5,
            description="API keys/tokens found in memory"
        ))
        
        features.append(AIFeature(
            name="private_key_count",
            value=float(private_key_count),
            weight=3.0,
            description="Private keys found in memory"
        ))
        
        return features
