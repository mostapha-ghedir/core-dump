"""
AI Analysis API Route
====================
API endpoint for AI-powered memory forensics analysis.

Endpoints:
- POST /api/ai/analyze/{analysis_id} - Run AI analysis
- GET /api/ai/result/{analysis_id} - Get AI analysis result
- GET /api/ai/status - Get ML engine status
"""

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional, List, Dict, Any

from backend.app.model.forensics_db import get_db, Analysis
from backend.forensics_engine.ml.ml_engine import MLEngine, get_ml_engine
from backend.forensics_engine.ml.schemas import MLConfig, AIAnalysisResult
import json
import os

router = APIRouter(prefix="/api/ai", tags=["AI Analysis"])

# In-memory cache for AI results (production should use database)
ai_results_cache: Dict[str, AIAnalysisResult] = {}


class AIAnalyzeRequest(BaseModel):
    """Request body for AI analysis"""
    analysis_id: str
    enable_ml: bool = True


class AIConfigRequest(BaseModel):
    """Request body for ML configuration"""
    enabled: bool = True
    min_confidence_threshold: float = 0.5
    use_anomaly_detection: bool = True
    use_behavioral_analysis: bool = True


@router.post("/analyze/{analysis_id}")
async def run_ai_analysis(
    analysis_id: str,
    db: Session = Depends(get_db)
):
    """
    Run AI analysis on an existing analysis.
    
    This endpoint:
    1. Gets the original analysis data from the database
    2. Runs ML analysis on it
    3. Returns AI-generated risk scores and explanations
    """
    try:
        # Get analysis from database
        analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
        
        if not analysis:
            raise HTTPException(
                status_code=404,
                detail=f"Analysis with ID {analysis_id} not found"
            )
        
        # Parse the analysis data
        # Use results field from database
        if analysis.results:
            if isinstance(analysis.results, dict):
                analysis_data = analysis.results
            else:
                analysis_data = analysis.results
        elif analysis.raw_results:
            if isinstance(analysis.raw_results, dict):
                analysis_data = analysis.raw_results
            else:
                analysis_data = analysis.raw_results
        else:
            # Create minimal data structure from available fields
            analysis_data = {
                "processes": [],
                "network": [],
                "dlls": [],
                "strings": [],
                "entropy_regions": [],
                "indicators": []
            }
        
        # Normalize field names for ML engine
        # The database may have different field names
        normalized_data = {
            "processes": analysis_data.get("processes", []),
            "network": analysis_data.get("network_connections", analysis_data.get("network", [])),
            "dlls": analysis_data.get("dlls", []),
            "strings": analysis_data.get("suspicious_strings", []),
            "entropy_regions": analysis_data.get("entropy_regions", []),
            "indicators": []
        }
        
        # Add all threat indicators to a single list
        for key in ["process_anomalies", "powershell_threats", "injection_indicators", 
                   "ransomware_indicators", "rootkit_indicators", "c2_indicators", 
                   "fileless_indicators"]:
            if key in analysis_data:
                normalized_data["indicators"].extend(analysis_data[key])
        
        # Run ML analysis
        ml_engine = get_ml_engine()
        result = ml_engine.analyze(analysis_id, normalized_data)
        
        # Cache the result
        ai_results_cache[analysis_id] = result
        
        return {
            "status": "success",
            "analysis_id": analysis_id,
            "ai_result": result.model_dump()
        }
        
    except HTTPException:
        raise
    except Exception as e:
        import traceback
        return JSONResponse(
            status_code=500,
            content={
                "error": "AI analysis failed",
                "details": str(e),
                "traceback": traceback.format_exc()
            }
        )


@router.get("/result/{analysis_id}")
async def get_ai_result(analysis_id: str):
    """
    Get AI analysis result for a given analysis ID.
    """
    # Check cache first
    if analysis_id in ai_results_cache:
        return {
            "status": "success",
            "analysis_id": analysis_id,
            "ai_result": ai_results_cache[analysis_id].model_dump(),
            "source": "cache"
        }
    
    # Try to load from file
    result_file = os.path.join("reports", f"ai_{analysis_id}.json")
    if os.path.exists(result_file):
        with open(result_file, 'r') as f:
            data = json.load(f)
        return {
            "status": "success",
            "analysis_id": analysis_id,
            "ai_result": data,
            "source": "file"
        }
    
    raise HTTPException(
        status_code=404,
        detail=f"AI result for analysis {analysis_id} not found"
    )


@router.get("/status")
async def get_ml_status():
    """
    Get ML Engine status and configuration.
    """
    ml_engine = get_ml_engine()
    models_info = ml_engine.get_available_models()
    
    return {
        "status": "operational" if ml_engine.config.enabled else "disabled",
        "config": {
            "enabled": ml_engine.config.enabled,
            "min_confidence_threshold": ml_engine.config.min_confidence_threshold,
            "use_anomaly_detection": ml_engine.config.use_anomaly_detection,
            "use_behavioral_analysis": ml_engine.config.use_behavioral_analysis
        },
        "models": models_info,
        "cached_results": len(ai_results_cache)
    }


@router.post("/config")
async def update_ml_config(config: AIConfigRequest):
    """
    Update ML Engine configuration.
    """
    ml_config = MLConfig(
        enabled=config.enabled,
        min_confidence_threshold=config.min_confidence_threshold,
        use_anomaly_detection=config.use_anomaly_detection,
        use_behavioral_analysis=config.use_behavioral_analysis
    )
    
    # Create new engine with updated config (replaces singleton)
    from backend.forensics_engine.ml.ml_engine import MLEngine
    MLEngine(ml_config)
    
    return {
        "status": "success",
        "message": "ML configuration updated",
        "config": ml_config.model_dump()
    }


@router.get("/threats/{analysis_id}")
async def get_threat_summary(analysis_id: str):
    """
    Get a summary of threats detected by AI for an analysis.
    Returns only malicious/suspicious items with recommendations.
    """
    # Try to get from cache first
    if analysis_id in ai_results_cache:
        result = ai_results_cache[analysis_id]
        
        return {
            "analysis_id": analysis_id,
            "risk_score": result.ai_risk_score,
            "risk_level": result.ai_risk_level.value,
            "confidence": result.ai_confidence,
            "threat_count": len(result.threats_detected),
            "threats": [
                {
                    "category": t.category.value,
                    "description": t.description,
                    "process_name": t.process_name,
                    "pid": t.affected_pid,
                    "confidence": t.confidence,
                    "recommendation": t.recommendation
                }
                for t in result.threats_detected
            ],
            "recommendations": result.recommendations
        }
    
    raise HTTPException(
        status_code=404,
        detail=f"AI result for analysis {analysis_id} not found"
    )
