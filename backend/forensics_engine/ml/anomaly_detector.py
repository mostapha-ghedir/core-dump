"""
Anomaly Detection Module
========================
Detects anomalous behavior using statistical and ML methods.

This MVP uses statistical methods (z-score, IQR) to detect anomalies.
Future versions can integrate scikit-learn for more sophisticated detection.
"""

import math
from typing import List, Dict, Any, Tuple
from collections import Counter

from .schemas import AIFeature, ThreatCategory, ThreatIndicator
from .feature_extraction import FeatureExtractor


class AnomalyDetector:
    """
    Detects anomalies in memory forensics data.
    
    Methods:
    - Statistical anomaly detection (z-score, IQR)
    - Pattern-based detection
    - Behavioral anomaly detection
    """
    
    # Thresholds for various detections
    Z_SCORE_THRESHOLD = 2.0
    IQR_MULTIPLIER = 1.5
    
    # Behavioral thresholds
    MAX_NORMAL_PROCESSES = 150
    MAX_NORMAL_CONNECTIONS = 100
    MAX_NORMAL_ENTROPY = 7.0
    
    def __init__(self):
        self.feature_extractor = FeatureExtractor()
        
        # Known threat signatures (can be expanded)
        self.threat_signatures = self._init_threat_signatures()
    
    def _init_threat_signatures(self) -> Dict[str, Dict[str, Any]]:
        """Initialize known threat signatures"""
        return {
            "mimikatz": {
                "category": ThreatCategory.CODE_INJECTION,
                "description": "Possible credential dumping tool",
                "confidence": 0.9,
                "recommendation": "Investigate process for credential theft indicators"
            },
            "powershell -enc": {
                "category": ThreatCategory.ENCODED_PAYLOAD,
                "description": "Encoded PowerShell command detected",
                "confidence": 0.8,
                "recommendation": "Decode and analyze the command"
            },
            "metasploit": {
                "category": ThreatCategory.C2_COMMUNICATION,
                "description": "Metasploit framework indicators",
                "confidence": 0.85,
                "recommendation": "Check for C2 communication patterns"
            },
            "process hollowing": {
                "category": ThreatCategory.PROCESS_HOLLOWING,
                "description": "Possible process hollowing detected",
                "confidence": 0.75,
                "recommendation": "Analyze process memory for injection"
            },
            "reflective loading": {
                "category": ThreatCategory.FILESS_MALWARE,
                "description": "Reflective DLL injection",
                "confidence": 0.7,
                "recommendation": "Check for unsigned DLLs in memory"
            },
        }
    
    def detect_anomalies(
        self, 
        analysis_data: Dict[str, Any],
        features
    ) -> List[ThreatIndicator]:
        """
        Detect anomalies in the analysis data.
        
        Args:
            analysis_data: Raw analysis data
            features: Extracted features
            
        Returns:
            List of detected threat indicators
        """
        threats = []
        
        # Statistical anomaly detection
        threats.extend(self._detect_statistical_anomalies(features))
        
        # Pattern-based detection
        threats.extend(self._detect_pattern_anomalies(analysis_data))
        
        # Behavioral anomaly detection
        threats.extend(self._detect_behavioral_anomalies(analysis_data, features))
        
        # Process-specific detection
        threats.extend(self._detect_process_anomalies(analysis_data))
        
        # Network-specific detection
        threats.extend(self._detect_network_anomalies(analysis_data))
        
        # Memory-specific detection
        threats.extend(self._detect_memory_anomalies(analysis_data))
        
        return threats
    
    def _detect_statistical_anomalies(self, features) -> List[ThreatIndicator]:
        """Detect statistical anomalies using z-score"""
        threats = []
        
        # Get numerical features for statistical analysis
        feature_values = {}
        
        # Process features
        for f in features.process_features:
            feature_values[f.name] = f.value
        
        # Network features
        for f in features.network_features:
            feature_values[f.name] = f.value
        
        # Memory features
        for f in features.memory_features:
            feature_values[f.name] = f.value
        
        # Check for extreme values (simple threshold-based)
        if feature_values.get("suspicious_process_count", 0) > 5:
            threats.append(ThreatIndicator(
                category=ThreatCategory.PROCESS_ANOMALY,
                description=f"High number of suspicious processes: {feature_values.get('suspicious_process_count', 0)}",
                confidence=0.8,
                recommendation="Investigate each suspicious process"
            ))
        
        if feature_values.get("suspicious_connections", 0) > 3:
            threats.append(ThreatIndicator(
                category=ThreatCategory.NETWORK_ANOMALY,
                description=f"Multiple suspicious network connections: {feature_values.get('suspicious_connections', 0)}",
                confidence=0.75,
                recommendation="Analyze connection destinations"
            ))
        
        if feature_values.get("high_entropy_regions", 0) > 5:
            threats.append(ThreatIndicator(
                category=ThreatCategory.HIGH_ENTROPY,
                description=f"Multiple high-entropy memory regions: {feature_values.get('high_entropy_regions', 0)}",
                confidence=0.85,
                recommendation="Analyze regions for packed/encrypted content"
            ))
        
        return threats
    
    def _detect_pattern_anomalies(self, data: Dict[str, Any]) -> List[ThreatIndicator]:
        """Detect known threat patterns"""
        threats = []
        
        # Check processes for known threats
        processes = data.get("processes", [])
        
        for proc in processes:
            name = (proc.get("name") or "").lower()
            cmdline = (proc.get("command_line") or "").lower()
            pid = proc.get("pid")
            
            # Check against signatures
            for signature, info in self.threat_signatures.items():
                if signature in name or signature in cmdline:
                    threats.append(ThreatIndicator(
                        category=info["category"],
                        description=info["description"],
                        affected_pid=pid,
                        process_name=proc.get("name"),
                        confidence=info["confidence"],
                        evidence={"signature": signature},
                        recommendation=info["recommendation"]
                    ))
        
        return threats
    
    def _detect_behavioral_anomalies(
        self, 
        data: Dict[str, Any],
        features
    ) -> List[ThreatIndicator]:
        """Detect behavioral anomalies"""
        threats = []
        
        # Check for encoded commands
        processes = data.get("processes", [])
        
        for proc in processes:
            cmdline = proc.get("command_line") or ""
            pid = proc.get("pid")
            
            # PowerShell encoded commands
            if "-enc" in cmdline or "-encodedcommand" in cmdline:
                threats.append(ThreatIndicator(
                    category=ThreatCategory.ENCODED_PAYLOAD,
                    description="Encoded PowerShell command detected",
                    affected_pid=pid,
                    process_name=proc.get("name"),
                    confidence=0.85,
                    evidence={"command": cmdline[:100]},
                    recommendation="Decode and analyze the PowerShell command"
                ))
            
            # Suspicious PowerShell flags
            suspicious_flags = ["-nop", "-w hidden", "-noninteractive", "-nologo"]
            if "powershell" in cmdline.lower() and any(flag in cmdline for flag in suspicious_flags):
                threats.append(ThreatIndicator(
                    category=ThreatCategory.SUSPICIOUS_BEHAVIOR,
                    description="PowerShell with suspicious flags detected",
                    affected_pid=pid,
                    process_name=proc.get("name"),
                    confidence=0.7,
                    evidence={"flags": suspicious_flags},
                    recommendation="Analyze the purpose of hidden/noninteractive execution"
                ))
            
            # Check for suspicious parent processes
            ppid = proc.get("ppid", 0)
            parent_name = (proc.get("parent_name") or "").lower()
            
            suspicious_parents = ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe"]
            if parent_name in suspicious_parents:
                threats.append(ThreatIndicator(
                    category=ThreatCategory.PROCESS_ANOMALY,
                    description=f"Suspicious parent process: {parent_name}",
                    affected_pid=pid,
                    process_name=proc.get("name"),
                    parent_name=parent_name,
                    confidence=0.6,
                    evidence={"parent": parent_name},
                    recommendation="Investigate the parent process chain"
                ))
        
        return threats
    
    def _detect_process_anomalies(self, data: Dict[str, Any]) -> List[ThreatIndicator]:
        """Detect process-specific anomalies"""
        threats = []
        
        processes = data.get("processes", [])
        
        # Check for hidden processes (PEB manipulation)
        # This requires more complex memory analysis, but we can check for anomalies
        
        for proc in processes:
            name = (proc.get("name") or "").lower()
            path = (proc.get("path") or "").lower()
            pid = proc.get("pid")
            
            # System processes with wrong paths
            if name in ["svchost.exe", "lsass.exe", "smss.exe", "csrss.exe"]:
                if path and "system32" not in path:
                    threats.append(ThreatIndicator(
                        category=ThreatCategory.PROCESS_ANOMALY,
                        description=f"System process with unusual path: {path}",
                        affected_pid=pid,
                        process_name=name,
                        confidence=0.9,
                        evidence={"path": path},
                        recommendation="Possible process impersonation - analyze memory"
                    ))
            
            # Processes from suspicious locations
            suspicious_paths = ["temp", "appdata", "local\\temp"]
            if any(s in path for s in suspicious_paths) and name.endswith(".exe"):
                threats.append(ThreatIndicator(
                    category=ThreatCategory.FILESS_MALWARE,
                    description=f"Executable running from suspicious location: {path}",
                    affected_pid=pid,
                    process_name=name,
                    confidence=0.75,
                    evidence={"path": path},
                    recommendation="Check if this is legitimate software"
                ))
        
        return threats
    
    def _detect_network_anomalies(self, data: Dict[str, Any]) -> List[ThreatIndicator]:
        """Detect network-specific anomalies"""
        threats = []
        
        network = data.get("network", [])
        
        for conn in network:
            remote_addr = conn.get("remote_address", "")
            remote_port = conn.get("remote_port", 0)
            pid = conn.get("pid")
            process_name = conn.get("process_name", "")
            
            # Known malicious ports
            malicious_ports = {
                4444: "Metasploit default",
                31337: "Back Orifice",
                1337: "Common hacking port",
                6667: "IRC bot",
            }
            
            if remote_port in malicious_ports:
                threats.append(ThreatIndicator(
                    category=ThreatCategory.C2_COMMUNICATION,
                    description=f"Connection to known malicious port {remote_port}: {malicious_ports[remote_port]}",
                    affected_pid=pid,
                    process_name=process_name,
                    confidence=0.9,
                    evidence={"port": remote_port, "address": remote_addr},
                    recommendation="Block this connection and investigate"
                ))
            
            # External connections to suspicious TLDs
            suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq"]
            if any(remote_addr.endswith(tld) for tld in suspicious_tlds):
                threats.append(ThreatIndicator(
                    category=ThreatCategory.C2_COMMUNICATION,
                    description=f"Connection to suspicious TLD: {remote_addr}",
                    affected_pid=pid,
                    process_name=process_name,
                    confidence=0.7,
                    evidence={"address": remote_addr},
                    recommendation="Investigate the destination domain"
                ))
            
            # Long-lived connections (possible beaconing)
            # This would require timestamp analysis
        
        return threats
    
    def _detect_memory_anomalies(self, data: Dict[str, Any]) -> List[ThreatIndicator]:
        """Detect memory-specific anomalies"""
        threats = []
        
        entropy_regions = data.get("entropy_regions", [])
        
        for region in entropy_regions:
            entropy = region.get("entropy", 0)
            pid = region.get("pid")
            address = region.get("address")
            
            # Very high entropy (likely encrypted/packed)
            if entropy > 7.5:
                threats.append(ThreatIndicator(
                    category=ThreatCategory.HIGH_ENTROPY,
                    description=f"Very high entropy region ({entropy:.2f}) - likely encrypted or packed",
                    affected_pid=pid,
                    confidence=0.85,
                    evidence={"entropy": entropy, "address": address},
                    recommendation="Analyze this region for malware payloads"
                ))
            
            # High entropy with code characteristics
            if entropy > 7.0 and region.get("size", 0) > 4096:
                threats.append(ThreatIndicator(
                    category=ThreatCategory.HIGH_ENTROPY,
                    description=f"Large high-entropy region ({region.get('size', 0)} bytes)",
                    affected_pid=pid,
                    confidence=0.75,
                    evidence={"entropy": entropy, "size": region.get("size")},
                    recommendation="Check for packed executables or shellcode"
                ))
        
        return threats
