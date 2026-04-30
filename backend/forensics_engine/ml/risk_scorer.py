"""
Risk Scoring Module
==================
Calculates risk scores based on detected threats and features.

Generates:
- ai_risk_score (0-100)
- ai_risk_level (Low/Medium/High/Critical)
- ai_confidence (0-1)
- ai_explanation (human-readable summary)
"""

from typing import List, Dict, Any
from collections import defaultdict

from .schemas import (
    AIAnalysisResult, 
    AIFeatures, 
    AIRiskLevel,
    ThreatIndicator,
    ThreatCategory
)
from .anomaly_detector import AnomalyDetector


class RiskScorer:
    """
    Calculates risk scores and generates explanations.
    
    This module combines:
    - Threat severity
    - Feature analysis
    - Confidence scoring
    - Explanation generation
    """
    
    # Category severity weights
    CATEGORY_WEIGHTS = {
        ThreatCategory.C2_COMMUNICATION: 25,
        ThreatCategory.RANSOMWARE_BEHAVIOR: 25,
        ThreatCategory.CODE_INJECTION: 20,
        ThreatCategory.PROCESS_HOLLOWING: 20,
        ThreatCategory.FILESS_MALWARE: 18,
        ThreatCategory.ENCODED_PAYLOAD: 15,
        ThreatCategory.PRIVILEGE_ESCALATION: 15,
        ThreatCategory.LATERAL_MOVEMENT: 20,
        ThreatCategory.HIGH_ENTROPY: 12,
        ThreatCategory.PROCESS_ANOMALY: 10,
        ThreatCategory.NETWORK_ANOMALY: 10,
        ThreatCategory.SUSPICIOUS_BEHAVIOR: 8,
    }
    
    # Confidence factors
    HIGH_CONFIDENCE_THRESHOLD = 0.75
    MEDIUM_CONFIDENCE_THRESHOLD = 0.5
    
    def __init__(self):
        self.detector = AnomalyDetector()
    
    def calculate_risk(
        self,
        analysis_id: str,
        analysis_data: Dict[str, Any],
        features: AIFeatures,
        threats: List[ThreatIndicator]
    ) -> AIAnalysisResult:
        """
        Calculate the final risk assessment.
        
        Args:
            analysis_id: Unique identifier for this analysis
            analysis_data: Raw analysis data
            features: Extracted features
            threats: List of detected threats
            
        Returns:
            AIAnalysisResult with risk scores and explanations
        """
        # Calculate base risk score
        risk_score = self._calculate_base_risk(threats)
        
        # Adjust based on features
        risk_score = self._adjust_for_features(risk_score, features)
        
        # Ensure bounds
        risk_score = min(100, max(0, int(risk_score)))
        
        # Determine risk level
        risk_level = self._determine_risk_level(risk_score)
        
        # Calculate confidence
        confidence = self._calculate_confidence(threats, features)
        
        # Generate explanation
        explanation = self._generate_explanation(threats, features, risk_score)
        
        # Extract relevant data for result
        suspicious_processes = self._extract_suspicious_processes(analysis_data, threats)
        suspicious_connections = self._extract_suspicious_connections(analysis_data, threats)
        high_risk_regions = self._extract_high_risk_regions(analysis_data, threats)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(threats, risk_level)
        
        return AIAnalysisResult(
            analysis_id=analysis_id,
            ai_risk_score=risk_score,
            ai_risk_level=risk_level,
            ai_confidence=confidence,
            threats_detected=threats,
            suspicious_processes=suspicious_processes,
            suspicious_connections=suspicious_connections,
            high_risk_regions=high_risk_regions,
            features=features,
            ai_explanation=explanation,
            features_extracted=len(features.process_features) + 
                             len(features.network_features) + 
                             len(features.memory_features) + 
                             len(features.behavioral_features),
            recommendations=recommendations
        )
    
    def _calculate_base_risk(self, threats: List[ThreatIndicator]) -> float:
        """Calculate base risk from threats"""
        if not threats:
            return 0.0
        
        # Group threats by category
        category_scores = defaultdict(list)
        for threat in threats:
            weight = self.CATEGORY_WEIGHTS.get(threat.category, 10)
            # Weight by confidence
            weighted_score = weight * threat.confidence
            category_scores[threat.category].append(weighted_score)
        
        # Calculate total risk (capped)
        total_risk = 0.0
        
        for category, scores in category_scores.items():
            # Take the highest score per category
            max_score = max(scores) if scores else 0
            total_risk += max_score
        
        # Cap at 100
        return min(100, total_risk)
    
    def _adjust_for_features(self, base_risk: float, features: AIFeatures) -> float:
        """Adjust risk score based on extracted features"""
        adjustment = 0.0
        
        # Process feature adjustments
        for f in features.process_features:
            if f.name == "suspicious_process_ratio" and f.value > 0.1:
                adjustment += f.value * 20
            elif f.name == "suspicious_process_count" and f.value > 3:
                adjustment += f.value * 5
        
        # Network feature adjustments
        for f in features.network_features:
            if f.name == "suspicious_connections" and f.value > 0:
                adjustment += f.value * 10
            elif f.name == "external_connections" and f.value > 5:
                adjustment += f.value * 3
        
        # Memory feature adjustments
        for f in features.memory_features:
            if f.name == "high_entropy_regions" and f.value > 0:
                adjustment += f.value * 8
            elif f.name == "max_entropy" and f.value > 7.5:
                adjustment += 15
        
        # Behavioral adjustments
        for f in features.behavioral_features:
            if f.name == "critical_indicators" and f.value > 0:
                adjustment += f.value * 15
            elif f.name == "high_indicators" and f.value > 0:
                adjustment += f.value * 8
        
        return base_risk + adjustment
    
    def _determine_risk_level(self, risk_score: int) -> AIRiskLevel:
        """Determine risk level from score"""
        if risk_score >= 75:
            return AIRiskLevel.CRITICAL
        elif risk_score >= 50:
            return AIRiskLevel.HIGH
        elif risk_score >= 25:
            return AIRiskLevel.MEDIUM
        else:
            return AIRiskLevel.LOW
    
    def _calculate_confidence(
        self, 
        threats: List[ThreatIndicator],
        features: AIFeatures
    ) -> float:
        """Calculate confidence in the assessment"""
        if not threats:
            return 0.5  # Default confidence when no threats
        
        # Average confidence of threats
        avg_confidence = sum(t.confidence for t in threats) / len(threats)
        
        # Boost confidence if we have supporting features
        feature_boost = 0.0
        
        # Check for supporting evidence in features
        for f in features.behavioral_features:
            if f.name in ["critical_indicators", "high_indicators"] and f.value > 0:
                feature_boost += 0.1
        
        # Cap at 1.0
        confidence = min(1.0, avg_confidence + feature_boost)
        
        return round(confidence, 2)
    
    def _generate_explanation(
        self,
        threats: List[ThreatIndicator],
        features: AIFeatures,
        risk_score: int
    ) -> str:
        """Generate human-readable explanation"""
        if not threats:
            return "Analysis completed. No significant threats detected. The system appears to be operating normally."
        
        # Group threats by category
        categories = defaultdict(int)
        for threat in threats:
            categories[threat.category] += 1
        
        # Build explanation
        explanations = []
        
        # High severity threats
        high_severity = [
            ThreatCategory.C2_COMMUNICATION,
            ThreatCategory.RANSOMWARE_BEHAVIOR,
            ThreatCategory.CODE_INJECTION,
            ThreatCategory.PROCESS_HOLLOWING
        ]
        
        for cat in high_severity:
            if cat in categories:
                explanations.append(
                    f"⚠️ {cat.value.replace('_', ' ').title()}: {categories[cat]} detection(s)"
                )
        
        # Medium severity threats
        medium_severity = [
            ThreatCategory.FILESS_MALWARE,
            ThreatCategory.ENCODED_PAYLOAD,
            ThreatCategory.PRIVILEGE_ESCALATION
        ]
        
        for cat in medium_severity:
            if cat in categories:
                explanations.append(
                    f"🔶 {cat.value.replace('_', ' ').title()}: {categories[cat]} detection(s)"
                )
        
        # Lower severity
        for cat, count in categories.items():
            if cat not in high_severity and cat not in medium_severity:
                explanations.append(
                    f"🔹 {cat.value.replace('_', ' ').title()}: {count} detection(s)"
                )
        
        # Summary
        total_threats = len(threats)
        unique_categories = len(categories)
        
        explanation = (
            f"AI Analysis identified {total_threats} threat indicator(s) "
            f"across {unique_categories} categories with a risk score of {risk_score}/100. "
        )
        
        if explanations:
            explanation += "Key findings: " + "; ".join(explanations[:3])
        
        return explanation
    
    def _extract_suspicious_processes(
        self,
        data: Dict[str, Any],
        threats: List[ThreatIndicator]
    ) -> List[Dict[str, Any]]:
        """Extract suspicious processes from threats"""
        suspicious = []
        
        for threat in threats:
            if threat.affected_pid and threat.process_name:
                suspicious.append({
                    "pid": threat.affected_pid,
                    "name": threat.process_name,
                    "category": threat.category.value,
                    "description": threat.description,
                    "confidence": threat.confidence,
                    "recommendation": threat.recommendation
                })
        
        # Also get processes from data that match threat patterns
        processes = data.get("processes", [])
        for proc in processes:
            name = proc.get("name", "").lower()
            # Add more suspicious processes
            if any(kw in name for kw in ["mimikatz", "metasploit", "cobalt"]):
                if not any(s.get("pid") == proc.get("pid") for s in suspicious):
                    suspicious.append({
                        "pid": proc.get("pid"),
                        "name": proc.get("name"),
                        "category": "known_malware",
                        "description": f"Known malicious tool: {name}",
                        "confidence": 0.95,
                        "recommendation": "Immediate investigation required"
                    })
        
        return suspicious
    
    def _extract_suspicious_connections(
        self,
        data: Dict[str, Any],
        threats: List[ThreatIndicator]
    ) -> List[Dict[str, Any]]:
        """Extract suspicious connections from threats"""
        suspicious = []
        
        # Get network connections
        network = data.get("network", [])
        
        for conn in network:
            remote_addr = conn.get("remote_address", "")
            remote_port = conn.get("remote_port", 0)
            
            # Check for suspicious ports
            if remote_port in [4444, 31337, 1337, 6667]:
                suspicious.append({
                    "remote_address": remote_addr,
                    "remote_port": remote_port,
                    "pid": conn.get("pid"),
                    "process_name": conn.get("process_name"),
                    "category": "suspicious_port",
                    "risk": "HIGH"
                })
            
            # Check for suspicious TLDs
            if any(remote_addr.endswith(tld) for tld in [".tk", ".ml", ".ga", ".cf", ".gq"]):
                suspicious.append({
                    "remote_address": remote_addr,
                    "remote_port": remote_port,
                    "pid": conn.get("pid"),
                    "process_name": conn.get("process_name"),
                    "category": "suspicious_tld",
                    "risk": "MEDIUM"
                })
        
        return suspicious
    
    def _extract_high_risk_regions(
        self,
        data: Dict[str, Any],
        threats: List[ThreatIndicator]
    ) -> List[Dict[str, Any]]:
        """Extract high-risk memory regions"""
        regions = []
        
        entropy_regions = data.get("entropy_regions", [])
        
        for region in entropy_regions:
            if region.get("entropy", 0) > 7.0:
                regions.append({
                    "address": region.get("address"),
                    "size": region.get("size"),
                    "entropy": region.get("entropy"),
                    "pid": region.get("pid"),
                    "risk": "HIGH" if region.get("entropy", 0) > 7.5 else "MEDIUM"
                })
        
        return regions
    
    def _generate_recommendations(
        self,
        threats: List[ThreatIndicator],
        risk_level: AIRiskLevel
    ) -> List[str]:
        """Generate recommendations based on threats"""
        recommendations = []
        
        # Risk-based recommendations
        if risk_level == AIRiskLevel.CRITICAL:
            recommendations.append("🔴 CRITICAL: Immediate action required - isolate affected system")
            recommendations.append("🔴 Initiate incident response procedures")
        
        if risk_level in [AIRiskLevel.CRITICAL, AIRiskLevel.HIGH]:
            recommendations.append("⚠️ Collect forensic evidence and create disk image")
            recommendations.append("⚠️ Check for lateral movement indicators")
        
        # Category-specific recommendations
        categories = set(t.category for t in threats)
        
        if ThreatCategory.C2_COMMUNICATION in categories:
            recommendations.append("📡 Block identified C2 addresses at network perimeter")
            recommendations.append("📡 Search for additional compromised hosts")
        
        if ThreatCategory.FILESS_MALWARE in categories:
            recommendations.append("💻 Check registry for persistence mechanisms")
            recommendations.append("💻 Review scheduled tasks and WMI subscriptions")
        
        if ThreatCategory.CODE_INJECTION in categories:
            recommendations.append("💉 Analyze injected code patterns")
            recommendations.append("💉 Check for additional compromised processes")
        
        if ThreatCategory.ENCODED_PAYLOAD in categories:
            recommendations.append("🔐 Decode and analyze payload content")
            recommendations.append("🔐 Check for additional encoded commands")
        
        if ThreatCategory.RANSOMWARE_BEHAVIOR in categories:
            recommendations.append("🔒 Check for file encryption indicators")
            recommendations.append("🔒 Review backup integrity")
        
        # Default recommendation
        if not recommendations:
            recommendations.append("✅ Continue monitoring for anomalies")
        
        return recommendations
