"""
ML Engine Schemas
==================
Data models for AI/ML analysis results
"""

from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field
from enum import Enum


class AIRiskLevel(str, Enum):
    """AI Risk Level Classification"""
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class ThreatCategory(str, Enum):
    """Threat categories detected by ML"""
    FILESS_MALWARE = "fileless_malware"
    CODE_INJECTION = "code_injection"
    PROCESS_HOLLOWING = "process_hollowing"
    ENCODED_PAYLOAD = "encoded_payload"
    SUSPICIOUS_BEHAVIOR = "suspicious_behavior"
    NETWORK_ANOMALY = "network_anomaly"
    PROCESS_ANOMALY = "process_anomaly"
    HIGH_ENTROPY = "high_entropy"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    C2_COMMUNICATION = "c2_communication"
    RANSOMWARE_BEHAVIOR = "ransomware_behavior"


class AIFeature(BaseModel):
    """Individual feature extracted for ML analysis"""
    name: str
    value: float
    weight: float = 1.0
    description: str


class AIFeatures(BaseModel):
    """Collection of features extracted from analysis data"""
    process_features: List[AIFeature] = Field(default_factory=list)
    network_features: List[AIFeature] = Field(default_factory=list)
    memory_features: List[AIFeature] = Field(default_factory=list)
    behavioral_features: List[AIFeature] = Field(default_factory=list)


class ThreatIndicator(BaseModel):
    """Individual threat indicator found by ML"""
    category: ThreatCategory
    description: str
    affected_pid: Optional[int] = None
    process_name: Optional[str] = None
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: Dict[str, Any] = Field(default_factory=dict)
    recommendation: str


class AIAnalysisResult(BaseModel):
    """Complete AI analysis result"""
    analysis_id: str
    
    # Risk Assessment
    ai_risk_score: int = Field(ge=0, le=100, description="Overall risk score 0-100")
    ai_risk_level: AIRiskLevel
    ai_confidence: float = Field(ge=0.0, le=1.0, description="Confidence in the assessment")
    
    # Analysis Details
    threats_detected: List[ThreatIndicator] = Field(default_factory=list)
    suspicious_processes: List[Dict[str, Any]] = Field(default_factory=list)
    suspicious_connections: List[Dict[str, Any]] = Field(default_factory=list)
    high_risk_regions: List[Dict[str, Any]] = Field(default_factory=list)
    
    # Features Used
    features: AIFeatures = Field(default_factory=AIFeatures)
    
    # Explanation
    ai_explanation: str = Field(
        default="Analysis completed. No significant threats detected.",
        description="Human-readable explanation of the AI assessment"
    )
    
    # Metadata
    model_version: str = "1.0.0-mvp"
    features_extracted: int = 0
    processing_time_ms: int = 0
    
    # Recommendations
    recommendations: List[str] = Field(default_factory=list)


class MLConfig(BaseModel):
    """Configuration for ML Engine"""
    enabled: bool = True
    min_confidence_threshold: float = 0.5
    use_anomaly_detection: bool = True
    use_behavioral_analysis: bool = True
    use_ensemble: bool = True
    
    # Feature weights
    process_weight: float = 1.0
    network_weight: float = 1.0
    memory_weight: float = 1.0
    behavioral_weight: float = 1.0
    
    # Risk thresholds
    low_risk_threshold: int = 25
    medium_risk_threshold: int = 50
    high_risk_threshold: int = 75


# Default configuration
DEFAULT_ML_CONFIG = MLConfig()
