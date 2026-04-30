"""
ML Engine - Main Module
======================
Main entry point for ML-based memory forensics analysis.

Flow:
1. Receive analysis data from Analyzer/Detectors
2. Extract features
3. Detect anomalies
4. Calculate risk scores
5. Generate explanations and recommendations

This is an MVP that uses rule-based + statistical methods.
Can be extended with scikit-learn models in the future.
"""

import time
import json
import traceback
from typing import Dict, Any, Optional
from pathlib import Path

from .schemas import (
    AIAnalysisResult,
    AIFeatures,
    MLConfig,
    DEFAULT_ML_CONFIG
)
from .feature_extraction import FeatureExtractor
from .anomaly_detector import AnomalyDetector
from .risk_scorer import RiskScorer


class MLEngine:
    """
    Main ML Engine for memory forensics analysis.
    
    This engine:
    - Extracts features from analysis data
    - Detects anomalies using pattern matching and statistical methods
    - Calculates risk scores
    - Generates explanations and recommendations
    
    The engine is designed to be:
    - Modular (easy to swap components)
    - Configurable (can enable/disable features)
    - Extensible (can add new detection methods)
    """
    
    def __init__(self, config: Optional[MLConfig] = None):
        """
        Initialize the ML Engine.
        
        Args:
            config: ML configuration (optional, uses defaults)
        """
        self.config = config or DEFAULT_ML_CONFIG
        
        if not self.config.enabled:
            print("[ML Engine] Warning: ML Engine is disabled")
        
        # Initialize components
        self.feature_extractor = FeatureExtractor()
        self.anomaly_detector = AnomalyDetector()
        self.risk_scorer = RiskScorer()
        
        # Model storage path (for future model loading)
        self.model_path = Path(__file__).parent / "models"
        
        # Track loaded models
        self.models_loaded = False
    
    def analyze(
        self,
        analysis_id: str,
        analysis_data: Dict[str, Any]
    ) -> AIAnalysisResult:
        """
        Run ML analysis on the provided data.
        
        Args:
            analysis_id: Unique identifier for this analysis
            analysis_data: Dictionary containing analysis results from Analyzer
            
        Returns:
            AIAnalysisResult with risk scores, threats, and explanations
        """
        if not self.config.enabled:
            return self._create_disabled_result(analysis_id)
        
        start_time = time.time()
        
        try:
            # Step 1: Extract features
            features = self.feature_extractor.extract_all(analysis_data)
            
            # Step 2: Detect anomalies
            threats = self.anomaly_detector.detect_anomalies(analysis_data, features)
            
            # Step 3: Calculate risk scores
            result = self.risk_scorer.calculate_risk(
                analysis_id=analysis_id,
                analysis_data=analysis_data,
                features=features,
                threats=threats
            )
            
            # Add processing time
            result.processing_time_ms = int((time.time() - start_time) * 1000)
            
            return result
            
        except Exception as e:
            # طباعة تفاصيل الخطأ كاملة في التيرمينال للمساعدة في التصحيح
            print(f"\n❌ [ML Engine Error] {str(e)}")
            traceback.print_exc()
            # Return error result
            return self._create_error_result(analysis_id, str(e))
    
    def analyze_from_file(self, file_path: str) -> AIAnalysisResult:
        """
        Load analysis data from a JSON file and analyze it.
        
        Args:
            file_path: Path to JSON file with analysis data
            
        Returns:
            AIAnalysisResult
        """
        with open(file_path, 'r') as f:
            data = json.load(f)
        
        analysis_id = Path(file_path).stem
        return self.analyze(analysis_id, data)
    
    def _create_disabled_result(self, analysis_id: str) -> AIAnalysisResult:
        """Create a result indicating ML is disabled"""
        return AIAnalysisResult(
            analysis_id=analysis_id,
            ai_risk_score=0,
            ai_risk_level="Low",
            ai_confidence=0.0,
            ai_explanation="ML Engine is disabled in configuration"
        )
    
    def _create_error_result(self, analysis_id: str, error: str) -> AIAnalysisResult:
        """Create an error result"""
        return AIAnalysisResult(
            analysis_id=analysis_id,
            ai_risk_score=0,
            ai_risk_level="Low",
            ai_confidence=0.0,
            ai_explanation=f"Error during analysis: {error}",
            recommendations=["Check server logs for details"]
        )
    
    def get_available_models(self) -> Dict[str, Any]:
        """
        Get information about available ML models.
        
        This is a placeholder for future model management.
        """
        return {
            "status": "mvp",
            "method": "rule_based_statistical",
            "models": {
                "anomaly_detector": {
                    "type": "statistical",
                    "status": "loaded"
                },
                "risk_scorer": {
                    "type": "rule_based",
                    "status": "loaded"
                }
            },
            "scalability": "Can be extended with scikit-learn models"
        }
    
    def validate_input(self, data: Dict[str, Any]) -> bool:
        """
        Validate input data has required fields.
        
        Args:
            data: Analysis data to validate
            
        Returns:
            True if valid, False otherwise
        """
        required_fields = ["processes"]
        
        for field in required_fields:
            if field not in data:
                print(f"[ML Engine] Warning: Missing required field: {field}")
                return False
        
        return True
    
    # Future methods for model training and loading
    
    def save_model(self, name: str, data: Any) -> bool:
        """
        Save a trained model (placeholder).
        
        Args:
            name: Model name
            data: Model data
            
        Returns:
            True if successful
        """
        print(f"[ML Engine] save_model() not implemented in MVP")
        return False
    
    def load_model(self, name: str) -> Optional[Any]:
        """
        Load a pre-trained model (placeholder).
        
        Args:
            name: Model name
            
        Returns:
            Model data if found, None otherwise
        """
        print(f"[ML Engine] load_model() not implemented in MVP")
        return None
    
    def train_model(
        self,
        training_data: list,
        model_type: str = "anomaly"
    ) -> Dict[str, Any]:
        """
        Train a new model (placeholder for future implementation).
        
        Args:
            training_data: List of labeled training examples
            model_type: Type of model to train
            
        Returns:
            Training results
        """
        print(f"[ML Engine] train_model() not implemented in MVP")
        return {
            "status": "not_implemented",
            "message": "Training requires scikit-learn integration"
        }


# Singleton instance for easy access
_ml_engine_instance: Optional[MLEngine] = None


def get_ml_engine(config: Optional[MLConfig] = None) -> MLEngine:
    """
    Get or create the ML Engine singleton instance.
    
    Args:
        config: Optional configuration
        
    Returns:
        MLEngine instance
    """
    global _ml_engine_instance
    
    if _ml_engine_instance is None:
        _ml_engine_instance = MLEngine(config)
    
    return _ml_engine_instance


def run_ml_analysis(
    analysis_id: str,
    analysis_data: Dict[str, Any],
    config: Optional[MLConfig] = None
) -> AIAnalysisResult:
    """
    Convenience function to run ML analysis.
    
    Args:
        analysis_id: Analysis identifier
        analysis_data: Analysis data
        config: Optional configuration
        
    Returns:
        AIAnalysisResult
    """
    engine = get_ml_engine(config)
    return engine.analyze(analysis_id, analysis_data)
