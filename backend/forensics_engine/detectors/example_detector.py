# backend/forensics_engine/detectors/example_detector.py
"""
Example Modular Detector

This demonstrates how to create a detector using the new BaseDetector framework.
You can use this as a template for creating new detectors.

Author: Memory Analyzer Team
"""

import re
from typing import Dict, List, Any
from .base_detector import (
    BaseDetector, MalwareIndicator, DetectionResult,
    IndicatorSeverity, IndicatorConfidence, AttackStage,
    register_detector
)


@register_detector
class ExampleProcessDetector(BaseDetector):
    """
    Example detector that detects suspicious processes.
    
    This detector:
    - Consumes process artifacts
    - Produces MalwareIndicator results
    - Uses MITRE ATT&CK mapping
    - Provides confidence scoring
    """
    
    DETECTOR_NAME = "ExampleProcessDetector"
    DETECTOR_VERSION = "1.0.0"
    SUPPORTED_ARTIFACTS = {"processes"}
    
    # Suspicious process name patterns
    SUSPICIOUS_PATTERNS = [
        (r'mimikatz|kiwi|pwdump', "credential_theft", IndicatorSeverity.CRITICAL),
        (r'metasploit|msfvenom|cobalt', "remote_access", IndicatorSeverity.CRITICAL),
        (r'nc\.exe|ncat|netcat', "remote_access", IndicatorSeverity.HIGH),
        (r'psexec|wmiexec|smbexec', "lateral_movement", IndicatorSeverity.HIGH),
        (r'procdump|lsass', "credential_access", IndicatorSeverity.CRITICAL),
        (r'powershell.*-enc|cmd.*\/c', "execution", IndicatorSeverity.HIGH),
    ]
    
    # Suspicious paths
    SUSPICIOUS_PATHS = [
        '\\temp\\', '\\tmp\\', '\\appdata\\local\\temp',
        '\\\\', '/tmp/', '/var/tmp/', 'C:\\$Recycle.Bin'
    ]
    
    def detect(self, artifacts: Dict[str, List[Dict]]) -> DetectionResult:
        """
        Main detection method.
        
        Args:
            artifacts: Dictionary containing 'processes' list
            
        Returns:
            DetectionResult with detected indicators
        """
        result = DetectionResult(detector_name=self.DETECTOR_NAME)
        
        # Validate we have the required artifacts
        if not self.validate_artifacts(artifacts):
            result.errors.append("Required artifacts not available")
            return result
            
        processes = artifacts.get('processes', [])
        result.artifacts_processed = len(processes)
        
        for proc in processes:
            try:
                indicators = self._analyze_process(proc)
                result.indicators.extend(indicators)
            except Exception as e:
                result.errors.append(f"Error analyzing process: {e}")
                
        return result
        
    def _analyze_process(self, proc: Dict) -> List[MalwareIndicator]:
        """Analyze a single process for suspicious indicators"""
        indicators = []
        
        name = proc.get('name', '').lower()
        pid = proc.get('pid', 0)
        path = proc.get('path', '')
        cmdline = proc.get('command_line', '')
        ppid = proc.get('ppid', 0)
        
        # Check process name patterns
        for pattern, threat_type, severity in self.SUSPICIOUS_PATTERNS:
            if re.search(pattern, name, re.IGNORECASE):
                indicators.append(MalwareIndicator(
                    indicator_type=f"suspicious_process:{threat_type}",
                    name=f"Suspicious Process: {name}",
                    description=f"Process '{name}' matches known malware/attack tool pattern",
                    severity=severity,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.EXECUTION,
                    mitre_tactics=["Execution", "Persistence"],
                    mitre_techniques=["T1059", "T1547"],
                    pid=pid,
                    process_name=name,
                    parent_pid=ppid,
                    file_path=path,
                    command=cmdline,
                    detector_name=self.DETECTOR_NAME,
                    details={"matched_pattern": pattern}
                ))
                
        # Check for suspicious paths
        if path:
            path_lower = path.lower()
            if any(susp in path_lower for susp in self.SUSPICIOUS_PATHS):
                indicators.append(MalwareIndicator(
                    indicator_type="suspicious_process_path",
                    name=f"Suspicious Process Location",
                    description=f"Process '{name}' running from unusual path: {path}",
                    severity=IndicatorSeverity.MEDIUM,
                    confidence=IndicatorConfidence.MEDIUM,
                    attack_stage=AttackStage.EXECUTION,
                    pid=pid,
                    process_name=name,
                    file_path=path,
                    detector_name=self.DETECTOR_NAME
                ))
                
        # Check for parent process spoofing
        suspicious_ppid = {0, 4}  # System Idle, System
        if ppid in suspicious_ppid and name.lower() not in ['system', 'smss', 'csrss', 'wininit']:
            indicators.append(MalwareIndicator(
                indicator_type="process_spoofing",
                name="Possible PPID Spoofing",
                description=f"Process '{name}' has suspicious parent PID {ppid}",
                severity=IndicatorSeverity.MEDIUM,
                confidence=IndicatorConfidence.LOW,
                attack_stage=AttackStage.DEFENSE_EVASION,
                mitre_tactics=["Defense Evasion"],
                mitre_techniques=["T1034"],
                pid=pid,
                process_name=name,
                parent_pid=ppid,
                detector_name=self.DETECTOR_NAME
            ))
            
        return indicators


# ==========================================================
# ANOTHER EXAMPLE: Network Detector
# ==========================================================

@register_detector  
class ExampleNetworkDetector(BaseDetector):
    """
    Example network connection detector.
    """
    
    DETECTOR_NAME = "ExampleNetworkDetector"
    DETECTOR_VERSION = "1.0.0"
    SUPPORTED_ARTIFACTS = {"network_connections", "processes"}
    
    # Known malicious ports
    SUSPICIOUS_PORTS = {4444, 5555, 6666, 31337, 8080, 8443, 4443, 5554, 6667, 8888, 9001, 1337, 12345, 27374}
    
    # Suspicious IP patterns
    SUSPICIOUS_IP_PATTERNS = [
        r'^185\.', r'^91\.', r'^193\.', r'^46\.',
        r'^95\.', r'^194\.', r'^212\.', r'^178\.',
    ]
    
    def detect(self, artifacts: Dict[str, List[Dict]]) -> DetectionResult:
        """Detect suspicious network connections"""
        result = DetectionResult(detector_name=self.DETECTOR_NAME)
        
        connections = artifacts.get('network_connections', [])
        processes = artifacts.get('processes', [])
        
        # Build process name lookup
        proc_map = {p.get('pid'): p.get('name') for p in processes}
        
        result.artifacts_processed = len(connections)
        
        for conn in connections:
            indicators = self._analyze_connection(conn, proc_map)
            result.indicators.extend(indicators)
            
        return result
        
    def _analyze_connection(self, conn: Dict, proc_map: Dict) -> List[MalwareIndicator]:
        """Analyze a single network connection"""
        indicators = []
        
        remote_port = conn.get('remote_port', 0)
        remote_addr = conn.get('remote_address', '')
        pid = conn.get('pid', 0)
        proto = conn.get('protocol', '')
        
        process_name = proc_map.get(pid, 'unknown')
        
        # Check for suspicious ports
        if remote_port in self.SUSPICIOUS_PORTS:
            indicators.append(MalwareIndicator(
                indicator_type="suspicious_port",
                name="Known Malicious Port",
                description=f"Connection to suspicious port {remote_port}",
                severity=IndicatorSeverity.HIGH,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.EXFILTRATION,
                mitre_tactics=["Exfiltration", "Command and Control"],
                mitre_techniques=["T1041", "T1071"],
                pid=pid,
                process_name=process_name,
                network_target=remote_addr,
                network_port=remote_port,
                detector_name=self.DETECTOR_NAME,
                details={"protocol": proto, "suspicious_port": remote_port}
            ))
            
        # Check for suspicious IPs
        if remote_addr:
            for pattern in self.SUSPICIOUS_IP_PATTERNS:
                if re.match(pattern, remote_addr):
                    indicators.append(MalwareIndicator(
                        indicator_type="suspicious_ip",
                        name="Suspicious IP Address",
                        description=f"Connection to known malicious IP range: {remote_addr}",
                        severity=IndicatorSeverity.HIGH,
                        confidence=IndicatorConfidence.MEDIUM,
                        attack_stage=AttackStage.EXFILTRATION,
                        mitre_tactics=["Exfiltration"],
                        mitre_techniques=["T1041"],
                        pid=pid,
                        process_name=process_name,
                        network_target=remote_addr,
                        network_port=remote_port,
                        detector_name=self.DETECTOR_NAME
                    ))
                    break
                    
        return indicators


# ==========================================================
# FACTORY FUNCTION FOR COMPATIBILITY
# ==========================================================

def get_example_detectors():
    """Get all example detectors for testing"""
    return [
        ExampleProcessDetector(),
        ExampleNetworkDetector()
    ]
