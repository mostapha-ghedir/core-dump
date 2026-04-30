# backend/forensics_engine/detectors/correlation_engine.py
"""
Correlation Engine - Mimics Human Investigator Thinking
=====================================================
Phase 3: Deep Analysis

This engine correlates indicators from different detectors to:
1. Link suspicious processes to their behaviors
2. Build attack chains
3. Determine attack confidence
4. Identify attack patterns

How a human investigator thinks:
- "This process has C2 connection AND high-entropy memory AND shadow copy deletion"
- "This = ransomware because of the chain of events"
"""

from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict


class AttackCategory(Enum):
    """Attack categories for correlation"""
    RANSOMWARE = "ransomware"
    C2_IMPLANT = "c2_implant"
    CREDENTIAL_THEFT = "credential_theft"
    LATERAL_MOVEMENT = "lateral_movement"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    PERSISTENCE = "persistence"
    ROOTKIT = "rootkit"
    UNKNOWN = "unknown"


class ThreatConfidence(Enum):
    """Confidence levels for correlated attacks"""
    LOW = "low"           # 1-2 indicators, needs more evidence
    MEDIUM = "medium"     # 3-4 indicators, likely attack
    HIGH = "high"         # 5+ indicators, high confidence
    CONFIRMED = "confirmed"  # 7+ indicators with evidence chain


@dataclass
class ProcessContext:
    """Context for a single process"""
    pid: int
    name: str
    parent_pid: Optional[int] = None
    parent_name: Optional[str] = None
    path: Optional[str] = None
    command_line: Optional[str] = None
    
    indicators: List[Dict] = field(default_factory=list)
    network_connections: List[Dict] = field(default_factory=list)
    suspicious_handles: List[Dict] = field(default_factory=list)
    registry_access: List[Dict] = field(default_factory=list)


@dataclass
class AttackChain:
    """Represents a correlated attack chain"""
    category: AttackCategory
    primary_process: ProcessContext
    confidence: ThreatConfidence
    score: float
    
    indicators: List[Dict] = field(default_factory=list)
    timeline: List[Dict] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    mitre_tactics: List[str] = field(default_factory=list)
    
    description: str = ""
    recommendation: str = ""


class CorrelationEngine:
    """
    Correlates indicators across detectors to build attack chains
    
    This mimics how a human investigator thinks:
    1. Start with suspicious process
    2. Look for related behaviors (network, files, registry)
    3. Chain them together to form a complete picture
    """
    
    def __init__(self):
        self.process_contexts: Dict[int, ProcessContext] = {}
        self.attack_chains: List[AttackChain] = []
        
    def analyze(
        self,
        processes: List[Dict],
        network: List[Dict],
        indicators: Dict[str, List[Dict]],
        timeline: List[Dict] = None
    ) -> List[AttackChain]:
        """
        Main correlation analysis
        
        Args:
            processes: List of process dictionaries
            network: List of network connections
            indicators: Dict of all indicators from detectors
            timeline: Optional timeline events
            
        Returns:
            List of correlated attack chains
        """
        self.attack_chains = []
        timeline = timeline or []
        
        # 1. Build process contexts
        self._build_process_contexts(processes, network, indicators)
        
        # 2. Correlate for each category
        ransomware_chains = self._correlate_ransomware()
        c2_chains = self._correlate_c2_implant()
        credential_theft = self._correlate_credential_theft()
        persistence = self._correlate_persistence()
        
        # 3. Combine all chains
        self.attack_chains.extend(ransomware_chains)
        self.attack_chains.extend(c2_chains)
        self.attack_chains.extend(credential_theft)
        self.attack_chains.extend(persistence)
        
        # 4. Sort by confidence and score
        self.attack_chains.sort(key=lambda x: (x.confidence.value, x.score), reverse=True)
        
        return self.attack_chains
    
    def _build_process_contexts(
        self,
        processes: List[Dict],
        network: List[Dict],
        indicators: Dict[str, List[Dict]]
    ) -> None:
        """Build context for each process"""
        
        # Create process contexts
        for proc in processes:
            pid = proc.get('pid', 0)
            if not pid:
                continue
                
            ctx = ProcessContext(
                pid=pid,
                name=proc.get('name', 'unknown'),
                parent_pid=proc.get('ppid'),
                path=proc.get('path'),
                command_line=proc.get('command_line')
            )
            self.process_contexts[pid] = ctx
            
        # Map network connections to processes
        for conn in network:
            pid = conn.get('pid')
            if pid and pid in self.process_contexts:
                self.process_contexts[pid].network_connections.append(conn)
        
        # Map indicators to processes
        indicator_types = [
            'injection_indicators',
            'ransomware_indicators', 
            'rootkit_indicators',
            'c2_indicators',
            'persistence_indicators',
            'handle_indicators'
        ]
        
        for ind_type in indicator_types:
            ind_list = indicators.get(ind_type, [])
            for ind in ind_list:
                pid = ind.get('pid', 0)
                if pid and pid in self.process_contexts:
                    self.process_contexts[pid].indicators.append({
                        'type': ind_type,
                        'data': ind
                    })
    
    def _correlate_ransomware(self) -> List[AttackChain]:
        """Correlate ransomware indicators into attack chain"""
        chains = []
        
        # Key indicators for ransomware
        key_indicators = {
            'shadow_copy_deletion': 3.0,
            'ransom_note': 3.0,
            'high_entropy_memory': 2.0,
            'encryption_api': 2.0,
            'mass_file_access': 2.5,
            'c2_connection': 2.0,
            'security_bypass': 2.5,
            'process_hollowing': 2.0,
        }
        
        for pid, ctx in self.process_contexts.items():
            score = 0.0
            found_indicators = []
            techniques = []
            
            # Check each indicator type
            for ind in ctx.indicators:
                ind_data = ind.get('data', {})
                ind_type = ind_data.get('indicator_type', '')
                description = ind_data.get('description', '')
                
                # Shadow copy deletion (major indicator)
                if 'shadow' in description.lower() or 'vssadmin' in description.lower():
                    score += key_indicators['shadow_copy_deletion']
                    found_indicators.append(ind_data)
                    techniques.append('T1490')
                
                # Ransom note
                if 'ransom' in description.lower() or 'readme' in description.lower():
                    score += key_indicators['ransom_note']
                    found_indicators.append(ind_data)
                    techniques.append('T1486')
                
                # High entropy (encryption)
                if 'entropy' in description.lower():
                    score += key_indicators['high_entropy_memory']
                    found_indicators.append(ind_data)
                    techniques.append('T1027')
                
                # Security bypass
                if 'bypass' in description.lower() or 'security' in description.lower():
                    score += key_indicators['security_bypass']
                    found_indicators.append(ind_data)
                    techniques.append('T1562')
                
                # Process hollowing
                if 'hollow' in description.lower():
                    score += key_indicators['process_hollowing']
                    found_indicators.append(ind_data)
                    techniques.append('T1055')
            
            # Check network connections (C2)
            for conn in ctx.network_connections:
                port = conn.get('remote_port')
                if port in [4444, 5555, 6666, 8888]:
                    score += key_indicators['c2_connection']
                    techniques.append('T1071')
            
            # Build chain if score is significant
            if score >= 5.0:
                confidence = self._calculate_confidence(score, len(found_indicators))
                
                chain = AttackChain(
                    category=AttackCategory.RANSOMWARE,
                    primary_process=ctx,
                    confidence=confidence,
                    score=score,
                    indicators=found_indicators,
                    techniques=list(set(techniques)),
                    mitre_tactics=['Impact'],
                    description=self._generate_ransomware_description(ctx, found_indicators),
                    recommendation="ISOLATE - Do not reboot. Collect volatile data. Check for backup availability."
                )
                chains.append(chain)
        
        return chains
    
    def _correlate_c2_implant(self) -> List[AttackChain]:
        """Correlate C2 implant indicators"""
        chains = []
        
        suspicious_ports = {4444, 5555, 6666, 8080, 8443, 443, 53}
        
        for pid, ctx in self.process_contexts.items():
            score = 0.0
            found_indicators = []
            techniques = []
            
            # Check network for suspicious connections
            for conn in ctx.network_connections:
                remote = conn.get('remote_address', '')
                port = conn.get('remote_port')
                
                if port in suspicious_ports:
                    score += 2.0
                    found_indicators.append({
                        'type': 'network_connection',
                        'description': f"Connection to {remote}:{port}",
                        'severity': 'high'
                    })
                    techniques.append('T1071')
                
                # Check for .onion (Tor)
                if '.onion' in remote.lower():
                    score += 3.0
                    techniques.append('T1090.003')
                
                # Beaconing pattern (periodic connection)
                # This would require timeline analysis
            
            # Check for injection indicators
            for ind in ctx.indicators:
                ind_data = ind.get('data', {})
                if 'inject' in str(ind_data).lower():
                    score += 2.5
                    found_indicators.append(ind_data)
                    techniques.append('T1055')
            
            # Check for suspicious handles
            if ctx.suspicious_handles:
                score += 1.5
            
            if score >= 4.0:
                confidence = self._calculate_confidence(score, len(found_indicators))
                
                chain = AttackChain(
                    category=AttackCategory.C2_IMPLANT,
                    primary_process=ctx,
                    confidence=confidence,
                    score=score,
                    indicators=found_indicators,
                    techniques=list(set(techniques)),
                    mitre_tactics=['Command and Control'],
                    description=f"Process {ctx.name} (PID {pid}) shows C2 implant behavior",
                    recommendation="ISOLATE - Analyze network traffic. Check for lateral movement."
                )
                chains.append(chain)
        
        return chains
    
    def _correlate_credential_theft(self) -> List[AttackChain]:
        """Correlate credential theft indicators"""
        chains = []
        
        suspicious_processes = ['lsass.exe', 'sam', 'security', 'system']
        
        for pid, ctx in self.process_contexts.items():
            score = 0.0
            found_indicators = []
            techniques = []
            
            # Check for access to lsass (credential dumping)
            for handle in ctx.suspicious_handles:
                handle_name = str(handle.get('name', '')).lower()
                if any(s in handle_name for s in suspicious_processes):
                    score += 3.0
                    found_indicators.append({
                        'type': 'handle_access',
                        'description': f"Access to {handle_name}",
                        'severity': 'critical'
                    })
                    techniques.append('T1003')
            
            # Check process name for suspicious tools
            if ctx.name.lower() in ['mimikatz', 'pwdump', 'procdump', 'lsadump']:
                score += 5.0
                techniques.append('T1003')
            
            if score >= 3.0:
                confidence = self._calculate_confidence(score, len(found_indicators))
                
                chain = AttackChain(
                    category=AttackCategory.CREDENTIAL_THEFT,
                    primary_process=ctx,
                    confidence=confidence,
                    score=score,
                    indicators=found_indicators,
                    techniques=list(set(techniques)),
                    mitre_tactics=['Credential Access'],
                    description=f"Process {ctx.name} (PID {pid}) shows credential theft behavior",
                    recommendation="RESET CREDENTIALS - Check for privilege escalation and lateral movement."
                )
                chains.append(chain)
        
        return chains
    
    def _correlate_persistence(self) -> List[AttackChain]:
        """Correlate persistence mechanism indicators"""
        chains = []
        
        for pid, ctx in self.process_contexts.items():
            score = 0.0
            found_indicators = []
            techniques = []
            
            # Check for persistence indicators
            for ind in ctx.indicators:
                ind_data = ind.get('data', {})
                ind_type = ind_data.get('indicator_type', '')
                
                if 'persistence' in str(ind_type).lower():
                    score += 3.0
                    found_indicators.append(ind_data)
                    techniques.append('T1547')
                
                if 'registry' in str(ind_data).lower():
                    score += 2.0
                    techniques.append('T1112')
                
                if 'service' in str(ind_data).lower():
                    score += 2.5
                    techniques.append('T1050')
                
                if 'scheduled' in str(ind_data).lower():
                    score += 2.0
                    techniques.append('T1053')
            
            # Check registry access
            if ctx.registry_access:
                score += 1.5
            
            if score >= 3.0:
                confidence = self._calculate_confidence(score, len(found_indicators))
                
                chain = AttackChain(
                    category=AttackCategory.PERSISTENCE,
                    primary_process=ctx,
                    confidence=confidence,
                    score=score,
                    indicators=found_indicators,
                    techniques=list(set(techniques)),
                    mitre_tactics=['Persistence'],
                    description=f"Process {ctx.name} (PID {pid}) has persistence mechanisms",
                    recommendation="REMOVE PERSISTENCE - Check for privilege escalation."
                )
                chains.append(chain)
        
        return chains
    
    def _calculate_confidence(self, score: float, indicator_count: int) -> ThreatConfidence:
        """Calculate confidence based on score and indicator count"""
        if score >= 10 and indicator_count >= 5:
            return ThreatConfidence.CONFIRMED
        elif score >= 7 and indicator_count >= 3:
            return ThreatConfidence.HIGH
        elif score >= 4 and indicator_count >= 2:
            return ThreatConfidence.MEDIUM
        else:
            return ThreatConfidence.LOW
    
    def _generate_ransomware_description(self, ctx: ProcessContext, indicators: List[Dict]) -> str:
        """Generate human-readable ransomware description"""
        descriptions = []
        
        for ind in indicators:
            desc = ind.get('description', '')[:60]
            if desc:
                descriptions.append(desc)
        
        if not descriptions:
            return f"Process {ctx.name} (PID {ctx.pid}) exhibits ransomware-like behavior"
        
        return f"{ctx.name}: {'; '.join(descriptions[:3])}"


def correlate_indicators(
    processes: List[Dict],
    network: List[Dict],
    indicators: Dict[str, List[Dict]],
    timeline: List[Dict] = None
) -> List[AttackChain]:
    """
    Main entry point for correlation analysis
    
    Mimics how a human investigator thinks:
    - Starts with suspicious activity
    - Chains related indicators
    - Builds attack narrative
    """
    engine = CorrelationEngine()
    return engine.analyze(processes, network, indicators, timeline)
