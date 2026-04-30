# backend/forensics_engine/analyzer/threat_scorer.py
"""
Advanced Threat Scoring Engine

Redesigned threat scoring using:
- Indicator severity
- Indicator confidence
- Indicator count
- Behavior correlation
- Attack progression logic

Example:
    PowerShell encoded command
    + Suspicious network beacon
    + Persistence mechanism
    = HIGH / CRITICAL threat

Author: Memory Analyzer Team
"""

from typing import Dict, List, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


# ==========================================================
# ENUMS AND CONFIGURATION
# ==========================================================

class ThreatLevel(Enum):
    """Overall threat level classification"""
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"
    SEVERE = "severe"
    
    def __str__(self):
        return self.value


class AttackProgression(Enum):
    """Attack chain progression stages"""
    RECONNAISSANCE = 1
    INITIAL_ACCESS = 2
    EXECUTION = 3
    PERSISTENCE = 4
    PRIVILEGE_ESCALATION = 5
    DEFENSE_EVASION = 6
    CREDENTIAL_ACCESS = 7
    DISCOVERY = 8
    LATERAL_MOVEMENT = 9
    COLLECTION = 10
    EXFILTRATION = 11
    IMPACT = 12


# ==========================================================
# CORRELATION RULE DEFINITIONS
# ==========================================================

@dataclass
class CorrelationRule:
    """Defines a rule for correlating multiple indicators"""
    name: str
    required_indicators: List[str]  # Indicator type patterns to look for
    bonus_indicators: List[str]      # Additional indicators that boost score
    stage: AttackProgression
    base_score: float
    max_bonus: float
    description: str


# Pre-defined correlation rules
CORRELATION_RULES = [
    # PowerShell-based attacks
    CorrelationRule(
        name="powershell_encoded_execution",
        required_indicators=["powershell", "encoded", "-enc"],
        bonus_indicators=["download", "mimikatz", "credential"],
        stage=AttackProgression.EXECUTION,
        base_score=15.0,
        max_bonus=10.0,
        description="PowerShell with encoded command execution"
    ),
    
    # Code Injection
    CorrelationRule(
        name="code_injection_chain",
        required_indicators=["injection", "hollow", "reflective"],
        bonus_indicators=["hidden", "unsigned", "high_entropy"],
        stage=AttackProgression.EXECUTION,
        base_score=20.0,
        max_bonus=15.0,
        description="Code injection with evasion techniques"
    ),
    
    # Persistence
    CorrelationRule(
        name="persistence_establishment",
        required_indicators=["registry", "run", "autorun"],
        bonus_indicators=["service", "scheduled", "wmi"],
        stage=AttackProgression.PERSISTENCE,
        base_score=18.0,
        max_bonus=12.0,
        description="Persistence mechanism detected"
    ),
    
    # Credential Access
    CorrelationRule(
        name="credential_dumping",
        required_indicators=["lsass", "mimikatz", "credential"],
        bonus_indicators=["sam", "registry", "memory"],
        stage=AttackProgression.CREDENTIAL_ACCESS,
        base_score=25.0,
        max_bonus=15.0,
        description="Credential dumping activity"
    ),
    
    # C2 Communication
    CorrelationRule(
        name="c2_communication",
        required_indicators=["beacon", "c2", "suspicious_dns"],
        bonus_indicators=["tor", "onion", "long_polling"],
        stage=AttackProgression.EXFILTRATION,
        base_score=20.0,
        max_bonus=15.0,
        description="Command and control communication detected"
    ),
    
    # Ransomware
    CorrelationRule(
        name="ransomware_activity",
        required_indicators=["encrypt", "ransom"],
        bonus_indicators=["shadow_copy", "vssadmin", "key"],
        stage=AttackProgression.IMPACT,
        base_score=30.0,
        max_bonus=20.0,
        description="Ransomware activity detected"
    ),
    
    # Rootkit
    CorrelationRule(
        name="rootkit_indicators",
        required_indicators=["hook", "dkom", "hidden"],
        bonus_indicators=["kernel", "driver", "inline"],
        stage=AttackProgression.DEFENSE_EVASION,
        base_score=22.0,
        max_bonus=13.0,
        description="Rootkit technology detected"
    ),
    
    # Lateral Movement
    CorrelationRule(
        name="lateral_movement",
        required_indicators=["psexec", "wmiexec", "smb"],
        bonus_indicators=["scheduled", "service", "admin"],
        stage=AttackProgression.LATERAL_MOVEMENT,
        base_score=20.0,
        max_bonus=10.0,
        description="Lateral movement techniques detected"
    ),
]


# ==========================================================
# SCORING WEIGHTS
# ==========================================================

class ScoringWeights:
    """Weight configuration for threat scoring"""
    
    # Base severity weights
    SEVERITY_WEIGHTS = {
        "info": 0.0,
        "low": 1.0,
        "medium": 3.0,
        "high": 5.0,
        "critical": 8.0,
        "severe": 12.0
    }
    
    # Confidence multiplier
    CONFIDENCE_MULTIPLIERS = {
        "unknown": 0.3,
        "low": 0.5,
        "medium": 0.7,
        "high": 0.9,
        "confirmed": 1.0
    }
    
    # Attack stage weights (higher = later in kill chain)
    ATTACK_STAGE_WEIGHTS = {
        AttackProgression.RECONNAISSANCE: 1.0,
        AttackProgression.INITIAL_ACCESS: 2.0,
        AttackProgression.EXECUTION: 3.0,
        AttackProgression.PERSISTENCE: 5.0,
        AttackProgression.PRIVILEGE_ESCALATION: 5.0,
        AttackProgression.DEFENSE_EVASION: 4.0,
        AttackProgression.CREDENTIAL_ACCESS: 6.0,
        AttackProgression.DISCOVERY: 2.0,
        AttackProgression.LATERAL_MOVEMENT: 7.0,
        AttackProgression.COLLECTION: 6.0,
        AttackProgression.EXFILTRATION: 8.0,
        AttackProgression.IMPACT: 10.0
    }
    
    # Count-based multipliers (more indicators = higher score)
    @staticmethod
    def get_count_multiplier(count: int) -> float:
        if count == 0:
            return 0.0
        elif count == 1:
            return 1.0
        elif count <= 3:
            return 1.3
        elif count <= 5:
            return 1.6
        elif count <= 10:
            return 2.0
        else:
            return 2.5


# ==========================================================
# THREAT SCORE RESULT
# ==========================================================

@dataclass
class ThreatScoreResult:
    """Complete threat scoring result"""
    # Overall assessment
    overall_score: float
    threat_level: ThreatLevel
    
    # Component scores
    base_score: float
    correlation_bonus: float
    progression_score: float
    
    # Analysis details
    indicators_analyzed: int
    correlated_groups: int
    max_attack_stage: AttackProgression
    
    # Category breakdowns
    category_scores: Dict[str, float]
    critical_indicators: List[Dict]
    
    # Recommendation
    recommended_actions: List[str]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            'overall_score': self.overall_score,
            'threat_level': str(self.threat_level),
            'base_score': self.base_score,
            'correlation_bonus': self.correlation_bonus,
            'progression_score': self.progression_score,
            'indicators_analyzed': self.indicators_analyzed,
            'correlated_groups': self.correlated_groups,
            'max_attack_stage': self.max_attack_stage.name if self.max_attack_stage else None,
            'category_scores': self.category_scores,
            'critical_indicators': self.critical_indicators,
            'recommended_actions': self.recommended_actions
        }


# ==========================================================
# THREAT SCORER ENGINE
# ==========================================================

class ThreatScorer:
    """
    Advanced threat scoring engine.
    
    Analyzes indicators and calculates threat score using:
    1. Base severity scoring
    2. Indicator correlation
    3. Attack progression analysis
    4. Behavioral chaining
    """
    
    def __init__(self):
        self.correlation_rules = CORRELATION_RULES
        self.weights = ScoringWeights()
        
    def score_indicators(self, indicators: List[Dict]) -> ThreatScoreResult:
        """
        Calculate threat score from a list of indicators.
        
        Args:
            indicators: List of indicator dictionaries
            
        Returns:
            ThreatScoreResult with detailed scoring
        """
        if not indicators:
            return ThreatScoreResult(
                overall_score=0.0,
                threat_level=ThreatLevel.BENIGN,
                base_score=0.0,
                correlation_bonus=0.0,
                progression_score=0.0,
                indicators_analyzed=0,
                correlated_groups=0,
                max_attack_stage=AttackProgression.RECONNAISSANCE,
                category_scores={},
                critical_indicators=[],
                recommended_actions=["No threats detected"]
            )
            
        # Step 1: Calculate base scores
        base_score, category_scores, critical_indicators = self._calculate_base_scores(indicators)
        
        # Step 2: Find correlations
        correlation_bonus, correlated_groups = self._find_correlations(indicators)
        
        # Step 3: Calculate attack progression
        progression_score, max_stage = self._calculate_progression(indicators)
        
        # Step 4: Calculate final score
        total_score = base_score + correlation_bonus + progression_score
        
        # Step 5: Determine threat level
        threat_level = self._determine_threat_level(total_score, indicators)
        
        # Step 6: Generate recommendations
        recommendations = self._generate_recommendations(
            threat_level, critical_indicators, max_stage
        )
        
        return ThreatScoreResult(
            overall_score=round(total_score, 2),
            threat_level=threat_level,
            base_score=round(base_score, 2),
            correlation_bonus=round(correlation_bonus, 2),
            progression_score=round(progression_score, 2),
            indicators_analyzed=len(indicators),
            correlated_groups=correlated_groups,
            max_attack_stage=max_stage,
            category_scores={k: round(v, 2) for k, v in category_scores.items()},
            critical_indicators=critical_indicators,
            recommended_actions=recommendations
        )
        
    def _calculate_base_scores(self, indicators: List[Dict]) -> Tuple[float, Dict[str, float], List[Dict]]:
        """Calculate base severity scores"""
        total_score = 0.0
        category_scores: Dict[str, float] = defaultdict(float)
        critical_indicators = []
        
        for ind in indicators:
            # Get severity
            severity = ind.get('severity', 'medium').lower()
            severity_weight = self.weights.SEVERITY_WEIGHTS.get(severity, 1.0)
            
            # Get confidence
            confidence = ind.get('confidence', 'medium').lower()
            confidence_mult = self.weights.CONFIDENCE_MULTIPLIERS.get(confidence, 0.7)
            
            # Calculate indicator score
            indicator_score = severity_weight * confidence_mult
            
            # Apply count multiplier
            # Group similar indicators
            indicator_type = ind.get('indicator_type', 'unknown')
            count = sum(1 for i in indicators if i.get('indicator_type') == indicator_type)
            count_mult = self.weights.get_count_multiplier(count)
            indicator_score *= count_mult
            
            total_score += indicator_score
            
            # Track category scores
            category = ind.get('category', 'general')
            category_scores[category] += indicator_score
            
            # Track critical indicators
            if severity in ('critical', 'severe'):
                critical_indicators.append({
                    'type': indicator_type,
                    'description': ind.get('description', ''),
                    'severity': severity,
                    'process': ind.get('process_name', 'unknown'),
                    'pid': ind.get('pid')
                })
                
        return total_score, dict(category_scores), critical_indicators
        
    def _find_correlations(self, indicators: List[Dict]) -> Tuple[float, int]:
        """Find correlations between indicators"""
        bonus_score = 0.0
        matched_rules = 0
        
        # Convert indicators to searchable text
        indicator_texts = []
        for ind in indicators:
            text = " ".join(str(v).lower() for v in ind.values() if v)
            indicator_texts.append(text)
            
        all_text = " ".join(indicator_texts)
        
        # Check each correlation rule
        for rule in self.correlation_rules:
            required_matches = 0
            bonus_matches = 0
            
            for pattern in rule.required_indicators:
                if pattern.lower() in all_text:
                    required_matches += 1
                    
            for pattern in rule.bonus_indicators:
                if pattern.lower() in all_text:
                    bonus_matches += 1
            
            # Rule applies if all required indicators found
            if required_matches >= len(rule.required_indicators):
                matched_rules += 1
                bonus_score += rule.base_score
                
                # Add bonus for additional indicators
                bonus_ratio = min(bonus_matches / len(rule.bonus_indicators), 1.0)
                bonus_score += rule.max_bonus * bonus_ratio
                
        return bonus_score, matched_rules
        
    def _calculate_progression(self, indicators: List[Dict]) -> Tuple[float, AttackProgression]:
        """Calculate attack progression score"""
        max_stage = AttackProgression.RECONNAISSANCE
        progression_score = 0.0
        
        # Map indicator types to attack stages
        stage_indicators: Dict[AttackProgression, List[str]] = {
            AttackProgression.RECONNAISSANCE: ['scan', 'recon', 'discovery'],
            AttackProgression.INITIAL_ACCESS: ['initial_access', 'phishing', 'exploit'],
            AttackProgression.EXECUTION: ['execute', 'powershell', 'cmd', 'script'],
            AttackProgression.PERSISTENCE: ['persist', 'registry', 'autorun', 'service'],
            AttackProgression.PRIVILEGE_ESCALATION: ['elevate', 'privilege', 'system'],
            AttackProgression.DEFENSE_EVASION: ['evade', 'bypass', 'hook', 'hidden'],
            AttackProgression.CREDENTIAL_ACCESS: ['credential', 'lsass', 'mimikatz', 'password'],
            AttackProgression.LATERAL_MOVEMENT: ['lateral', 'psexec', 'wmiexec', 'smb'],
            AttackProgression.COLLECTION: ['collect', 'gather', 'exfil'],
            AttackProgression.EXFILTRATION: ['exfil', 'c2', 'beacon', 'dns'],
            AttackProgression.IMPACT: ['impact', 'ransom', 'encrypt', 'destroy']
        }
        
        for ind in indicators:
            text = " ".join(str(v).lower() for v in ind.values() if v)
            
            for stage, patterns in stage_indicators.items():
                if any(p in text for p in patterns):
                    stage_weight = self.weights.ATTACK_STAGE_WEIGHTS.get(stage, 1.0)
                    progression_score += stage_weight
                    
                    if stage.value > max_stage.value:
                        max_stage = stage
                        
        return progression_score, max_stage
        
    def _determine_threat_level(self, score: float, indicators: List[Dict]) -> ThreatLevel:
        """Determine threat level from score"""
        # Check for severe/critical indicators first
        severe_count = sum(
            1 for i in indicators 
            if i.get('severity', '').lower() in ('critical', 'severe')
        )
        
        if severe_count >= 3:
            return ThreatLevel.SEVERE
        elif severe_count >= 1 and score >= 20:
            return ThreatLevel.CRITICAL
        elif score >= 40:
            return ThreatLevel.CRITICAL
        elif score >= 25:
            return ThreatLevel.HIGH
        elif score >= 15:
            return ThreatLevel.MODERATE
        elif score >= 5:
            return ThreatLevel.SUSPICIOUS
        else:
            return ThreatLevel.BENIGN
            
    def _generate_recommendations(self, level: ThreatLevel, 
                                  critical: List[Dict],
                                  max_stage: AttackProgression) -> List[str]:
        """Generate recommended actions based on threat assessment"""
        recommendations = []
        
        if level in (ThreatLevel.SEVERE, ThreatLevel.CRITICAL):
            recommendations.append("IMMEDIATE ACTION REQUIRED: Isolate affected system")
            recommendations.append("Collect volatile memory for forensic analysis")
            recommendations.append("Review and block suspicious network connections")
            
        if level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL, ThreatLevel.SEVERE):
            recommendations.append("Enable enhanced logging and monitoring")
            recommendations.append("Review user accounts for compromise")
            recommendations.append("Check for unauthorized persistence mechanisms")
            
        if max_stage.value >= AttackProgression.PERSISTENCE.value:
            recommendations.append("Search for persistence mechanisms (registry, services, scheduled tasks)")
            
        if max_stage.value >= AttackProgression.CREDENTIAL_ACCESS.value:
            recommendations.append("Reset credentials for compromised accounts")
            recommendations.append("Review credential theft prevention measures")
            
        if max_stage.value >= AttackProgression.EXFILTRATION.value:
            recommendations.append("Review data exfiltration channels")
            recommendations.append("Check for C2 beaconing patterns")
            
        if not recommendations:
            recommendations.append("Continue monitoring for suspicious activity")
            
        return recommendations


# ==========================================================
# FACTORY FUNCTION
# ==========================================================

def create_threat_scorer() -> ThreatScorer:
    """Factory function to create a threat scorer instance"""
    return ThreatScorer()
