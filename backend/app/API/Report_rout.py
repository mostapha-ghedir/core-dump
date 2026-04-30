# -*- coding: utf-8 -*-
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session
from backend.app.model.forensics_db import get_db, Analysis
from backend.forensics_engine.reports.generator import ForensicReportGenerator
from backend.forensics_engine.correlation.schemas import RawDump
from backend.forensics_engine.correlation.engine import CorrelationEngine
import json

router = APIRouter(prefix="/report", tags=["Reporting"])


@router.get("/{analysis_id}", response_class=HTMLResponse)
async def get_report(
    analysis_id: int,
    format: str = "html",
    db: Session = Depends(get_db)
):
    """
    Generate a professional narrative forensic report.
    """
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    analysis_data = {}
    if analysis.results:
        if isinstance(analysis.results, str):
            analysis_data = json.loads(analysis.results)
        else:
            analysis_data = analysis.results

    metadata = {
        "id":                  analysis.id,
        "analysis_name":       analysis.analysis_name,
        "analysis_type":       analysis.analysis_type,
        "original_filename":   analysis.original_filename,
        "file_size":           analysis.file_size,
        "created_at":          analysis.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_seconds":    analysis.duration_seconds,
        "overall_risk_score":  analysis.overall_risk_score,
        "risk_level":          analysis.risk_level,
        "acquisition_tool":   "dodo Security Memory Acquirer",
        "target_system":      "Windows",
    }

    try:
        raw_dump = RawDump(
            processes=analysis_data.get("processes", []),
            network_connections=analysis_data.get("network_connections", []),
            timeline_events=analysis_data.get("timeline_events", []),
            c2_indicators=analysis_data.get("c2_indicators", []),
            persistence_indicators=analysis_data.get("persistence_indicators", []),
            powershell_threats=analysis_data.get("powershell_threats", []),
            ransomware_indicators=analysis_data.get("ransomware_indicators", []),
            process_anomalies=analysis_data.get("process_anomalies", []),
            hidden_processes=analysis_data.get("hidden_processes", []),
            yarascan=analysis_data.get("yarascan_results", []),
            defense_evasion_indicators=analysis_data.get("defense_evasion_indicators", []),
            lateral_movement_indicators=analysis_data.get("lateral_movement_indicators", []),
            privilege_escalation_indicators=analysis_data.get("privilege_escalation_indicators", []),
            exfiltration_indicators=analysis_data.get("exfiltration_indicators", []),
        )
        
        correlation_engine = CorrelationEngine()
        correlation_result = correlation_engine.process_dump(raw_dump)
        
        if correlation_result and correlation_result.chains:
            analysis_data["attack_chains"] = [c.model_dump() for c in correlation_result.chains]
        
        generator = ForensicReportGenerator(analysis_data, metadata)

        if format.lower() == "json":
            return JSONResponse(content=generator.get_context())
        else:
            html_content = generator.generate_html()
            return HTMLResponse(content=html_content)

    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")


@router.get("/{analysis_id}/simplified", response_class=HTMLResponse)
async def get_simplified_report(
    analysis_id: int,
    db: Session = Depends(get_db)
):
    """
    Generate a simplified report.
    """
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    analysis_data = {}
    if analysis.results:
        if isinstance(analysis.results, str):
            analysis_data = json.loads(analysis.results)
        else:
            analysis_data = analysis.results

    metadata = {
        "id":                  analysis.id,
        "analysis_name":       analysis.analysis_name,
        "analysis_type":       analysis.analysis_type,
        "original_filename":   analysis.original_filename,
        "file_size":           analysis.file_size,
        "created_at":          analysis.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_seconds":    analysis.duration_seconds,
        "overall_risk_score":  analysis.overall_risk_score,
        "risk_level":          analysis.risk_level,
        "acquisition_tool":    "dodo Security Memory Acquirer",
        "target_system":       "Windows",
    }

    try:
        raw_dump = RawDump(
            processes=analysis_data.get("processes", []),
            network_connections=analysis_data.get("network_connections", []),
            timeline_events=analysis_data.get("timeline_events", []),
            c2_indicators=analysis_data.get("c2_indicators", []),
            persistence_indicators=analysis_data.get("persistence_indicators", []),
            powershell_threats=analysis_data.get("powershell_threats", []),
            ransomware_indicators=analysis_data.get("ransomware_indicators", []),
            process_anomalies=analysis_data.get("process_anomalies", []),
            hidden_processes=analysis_data.get("hidden_processes", []),
            yarascan=analysis_data.get("yarascan_results", []),
            defense_evasion_indicators=analysis_data.get("defense_evasion_indicators", []),
            lateral_movement_indicators=analysis_data.get("lateral_movement_indicators", []),
            privilege_escalation_indicators=analysis_data.get("privilege_escalation_indicators", []),
            exfiltration_indicators=analysis_data.get("exfiltration_indicators", []),
        )
        
        correlation_engine = CorrelationEngine()
        correlation_result = correlation_engine.process_dump(raw_dump)
        
        if correlation_result and correlation_result.chains:
            analysis_data["attack_chains"] = [c.model_dump() for c in correlation_result.chains]
        
        generator = ForensicReportGenerator(analysis_data, metadata)
        html_content = generator.generate_html()
        return HTMLResponse(content=html_content)
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to generate simplified report: {str(e)}")