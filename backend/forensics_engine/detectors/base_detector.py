# backend/forensics_engine/detectors/base_detector.py
"""
Modular Detector Framework

Provides a unified base class for all threat detectors with:
- Consistent interface
- Artifact-agnostic design
- Confidence scoring
- Easy extensibility

Author: Memory Analyzer Team
"""

from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


# ==========================================================
# ENUMS
# ==========================================================

class IndicatorSeverity(Enum):
    """Severity levels for threat indicators"""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    
    def to_numeric(self) -> float:
        """Convert to numeric score for calculations"""
        mapping = {
            IndicatorSeverity.INFO: 0.0,
            IndicatorSeverity.LOW: 1.0,
            IndicatorSeverity.MEDIUM: 3.0,
            IndicatorSeverity.HIGH: 5.0,
            IndicatorSeverity.CRITICAL: 8.0
        }
        return mapping.get(self, 0.0)


class IndicatorConfidence(Enum):
    """Confidence levels for detections"""
    UNKNOWN = "unknown"
    LOW = "low"      # 0-30% confidence
    MEDIUM = "medium"  # 31-70% confidence
    HIGH = "high"    # 71-90% confidence
    CONFIRMED = "confirmed"  # 91-100% confidence
    
    def to_numeric(self) -> float:
        """Convert to numeric score for calculations"""
        mapping = {
            IndicatorConfidence.UNKNOWN: 0.0,
            IndicatorConfidence.LOW: 0.3,
            IndicatorConfidence.MEDIUM: 0.6,
            IndicatorConfidence.HIGH: 0.85,
            IndicatorConfidence.CONFIRMED: 0.95
        }
        return mapping.get(self, 0.0)


class AttackStage(Enum):
    """MITRE ATT&CK-like attack progression stages"""
    RECON = "recon"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral_movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


# ==========================================================
# DATA CLASSES
# ==========================================================

@dataclass
class MalwareIndicator:
    """
    Unified malware indicator format.
    
    This is the standard output format for all detectors.
    """
    # Core identification
    indicator_type: str
    name: str
    description: str
    
    # Severity and confidence
    severity: IndicatorSeverity = IndicatorSeverity.MEDIUM
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    
    # Attribution
    attack_stage: Optional[AttackStage] = None
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    
    # Process context
    pid: Optional[int] = None
    process_name: Optional[str] = None
    parent_pid: Optional[int] = None
    parent_name: Optional[str] = None
    
    # Technical details
    source_data: Optional[str] = None  # Where indicator was found
    injected_dll: Optional[str] = None
    injected_address: Optional[str] = None
    network_target: Optional[str] = None
    network_port: Optional[int] = None
    file_path: Optional[str] = None
    registry_key: Optional[str] = None
    command: Optional[str] = None
    
    # Metadata
    timestamp: datetime = field(default_factory=datetime.utcnow)
    detector_name: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    raw_evidence: Any = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return {
            'indicator_type': self.indicator_type,
            'name': self.name,
            'description': self.description,
            'severity': self.severity.value,
            'confidence': self.confidence.value,
            'attack_stage': self.attack_stage.value if self.attack_stage else None,
            'mitre_tactics': self.mitre_tactics,
            'mitre_techniques': self.mitre_techniques,
            'pid': self.pid,
            'process_name': self.process_name,
            'parent_pid': self.parent_pid,
            'parent_name': self.parent_name,
            'source_data': self.source_data,
            'injected_dll': self.injected_dll,
            'injected_address': self.injected_address,
            'network_target': self.network_target,
            'network_port': self.network_port,
            'file_path': self.file_path,
            'registry_key': self.registry_key,
            'command': self.command,
            'timestamp': self.timestamp.isoformat(),
            'detector_name': self.detector_name,
            'details': self.details,
        }
    
    def get_risk_score(self) -> float:
        """Calculate risk score based on severity and confidence"""
        severity_score = self.severity.to_numeric()
        confidence_score = self.confidence.to_numeric()
        return severity_score * confidence_score


@dataclass
class DetectionResult:
    """
    Container for detector results with metadata.
    """
    detector_name: str
    indicators: List[MalwareIndicator] = field(default_factory=list)
    execution_time_ms: float = 0.0
    artifacts_processed: int = 0
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    
    def get_total_risk_score(self) -> float:
        """Sum of all indicator risk scores"""
        return sum(ind.get_risk_score() for ind in self.indicators)
    
    def get_severity_counts(self) -> Dict[str, int]:
        """Count indicators by severity"""
        counts = {s.value: 0 for s in IndicatorSeverity}
        for ind in self.indicators:
            counts[ind.severity.value] += 1
        return counts


# ==========================================================
# BASE DETECTOR
# ==========================================================

class BaseDetector(ABC):
    """
    Abstract base class for all threat detectors.
    
    All detectors must implement the detect() method.
    They receive structured artifacts and produce MalwareIndicator results.
    
    Design principles:
    - Modularity: Each detector focuses on one threat category
    - Composability: Detectors can chain together
    - Testability: Detectors work with mock artifacts
    - Extensibility: Easy to add new detectors
    """
    
    # Class-level configuration
    DETECTOR_NAME: str = "BaseDetector"
    DETECTOR_VERSION: str = "1.0.0"
    SUPPORTED_ARTIFACTS: Set[str] = set()  # Artifacts this detector can consume
    
    def __init__(self):
        """Initialize detector with configuration"""
        self.logger = logging.getLogger(self.__class__.__name__)
        self.enabled = True
        
    @abstractmethod
    def detect(self, artifacts: Dict[str, List[Dict]]) -> DetectionResult:
        """
        Main detection method.
        
        Args:
            artifacts: Dictionary of artifact lists (processes, network, dlls, etc.)
            
        Returns:
            DetectionResult with indicators found
        """
        pass
    
    def validate_artifacts(self, artifacts: Dict[str, List[Dict]]) -> bool:
        """
        Validate that required artifacts are present.
        
        Returns True if all required artifacts are available.
        """
        for artifact_name in self.SUPPORTED_ARTIFACTS:
            if artifact_name not in artifacts or not artifacts[artifact_name]:
                self.logger.warning(
                    f"Artifact '{artifact_name}' not available for {self.DETECTOR_NAME}"
                )
                return False
        return True
    
    def get_indicators_by_severity(self, result: DetectionResult, 
                                   min_severity: IndicatorSeverity) -> List[MalwareIndicator]:
        """Filter indicators by minimum severity level"""
        severity_order = list(IndicatorSeverity)
        min_level = severity_order.index(min_severity)
        
        return [
            ind for ind in result.indicators 
            if severity_order.index(ind.severity) >= min_level
        ]
    
    def get_indicators_by_confidence(self, result: DetectionResult,
                                     min_confidence: IndicatorConfidence) -> List[MalwareIndicator]:
        """Filter indicators by minimum confidence level"""
        return [
            ind for ind in result.indicators 
            if ind.confidence.value >= min_confidence.value
        ]


# ==========================================================
# DETECTOR REGISTRY
# ==========================================================

class DetectorRegistry:
    """
    Registry for managing available detectors.
    
    Allows dynamic detector registration and retrieval.
    """
    
    _instance: Optional['DetectorRegistry'] = None
    _detectors: Dict[str, BaseDetector] = {}
    
    @classmethod
    def get_instance(cls) -> 'DetectorRegistry':
        """Get singleton instance"""
        if cls._instance is None:
            cls._instance = DetectorRegistry()
        return cls._instance
    
    def register(self, name: str, detector: BaseDetector) -> None:
        """Register a detector"""
        self._detectors[name] = detector
        logger.info(f"Registered detector: {name}")
    
    def get(self, name: str) -> Optional[BaseDetector]:
        """Get a detector by name"""
        return self._detectors.get(name)
    
    def get_all(self) -> Dict[str, BaseDetector]:
        """Get all registered detectors"""
        return self._detectors.copy()
    
    def get_enabled(self) -> Dict[str, BaseDetector]:
        """Get all enabled detectors"""
        return {
            name: det for name, det in self._detectors.items() 
            if det.enabled
        }
    
    def run_all(self, artifacts: Dict[str, List[Dict]]) -> List[DetectionResult]:
        """Run all enabled detectors"""
        results = []
        for name, detector in self.get_enabled().items():
            try:
                result = detector.detect(artifacts)
                results.append(result)
            except Exception as e:
                logger.error(f"Error running detector {name}: {e}")
                results.append(DetectionResult(
                    detector_name=name,
                    errors=[str(e)]
                ))
        return results


# ==========================================================
# DECORATOR FOR DETECTOR REGISTRATION
# ==========================================================

def register_detector(cls):
    """
    Decorator to auto-register a detector.
    
    Usage:
        @register_detector
        class MyDetector(BaseDetector):
            ...
    """
    DetectorRegistry.get_instance().register(cls.DETECTOR_NAME, cls())
    return cls
