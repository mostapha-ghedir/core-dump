# Memory Analysis System - Architectural Refactoring Guide

## Overview

This document describes the architectural refactoring performed on the malware memory analysis system.
The refactoring maintains backward compatibility with existing FastAPI routes and frontend while significantly improving the system's robustness and extensibility.

---

## Architecture Changes

### 1. Flexible JSON Schema Mapping (schema_mapper.py)

**Problem:** The system relied on rigid field names like `processes`, requiring exact matches.

**Solution:** Created dynamic schema detection that recognizes multiple naming conventions:

```python
# Instead of only "processes", now detects:
# process, processes, proc, procs, process_list, pslist, processus, task_list

from backend.forensics_engine.analyzer.schema_mapper import create_schema_mapper

mapper = create_schema_mapper()
detected = mapper.detect_schema(data)  # Returns detected fields
processes = mapper.get_field(data, "processes")  # Auto-fallbacks to alternatives
```

**Benefits:**
- Supports Volatility, Rekall, and custom JSON formats
- Auto-discovers available fields
- Reduces fallback hacks in analyzer code

---

### 2. Modular Detector Framework (base_detector.py)

**Problem:** Detectors were inconsistent in their interfaces and output formats.

**Solution:** Unified base class with standardized output:

```python
from backend.forensics_engine.detectors.base_detector import (
    BaseDetector, MalwareIndicator, DetectionResult,
    IndicatorSeverity, IndicatorConfidence, AttackStage, register_detector
)

@register_detector
class MyDetector(BaseDetector):
    DETECTOR_NAME = "MyDetector"
    SUPPORTED_ARTIFACTS = {"processes", "network_connections"}
    
    def detect(self, artifacts: Dict) -> DetectionResult:
        # Detection logic
        return DetectionResult(detector_name=self.DETECTOR_NAME, indicators=[...])
```

**Benefits:**
- Consistent interface across all detectors
- Built-in MITRE ATT&CK mapping
- Confidence scoring
- Easy registration and discovery

---

### 3. Advanced Threat Scoring (threat_scorer.py)

**Problem:** Simple severity weights (LOW=1, MEDIUM=3, HIGH=5, CRITICAL=8) were unrealistic.

**Solution:** Multi-factor scoring with behavior correlation:

```python
from backend.forensics_engine.analyzer.threat_scorer import create_threat_scorer

scorer = create_threat_scorer()
result = scorer.score_indicators(indicators)

# Result includes:
# - overall_score: Combined threat score
# - threat_level: BENIGN to SEVERE
# - correlation_bonus: Points for correlated behaviors
# - progression_score: Attack chain progression
# - recommended_actions: Based on findings
```

**Scoring Factors:**
1. **Base Severity** (0-12 points based on severity level)
2. **Confidence Multiplier** (0.3-1.0 based on detection confidence)
3. **Count Multiplier** (1.0-2.5x for multiple similar indicators)
4. **Correlation Bonus** (up to 30 points for behavior chains)
5. **Attack Progression** (1-10 points based on MITRE ATT&CK stage)

---

### 4. Refactored Pipeline (pipeline.py)

**Problem:** Unclear data flow with scattered fallback logic.

**Solution:** Clear six-stage pipeline:

```
Input JSON
    ↓
Schema Mapping (Flexible field detection)
    ↓
Artifact Extraction (Schema-agnostic)
    ↓
Artifact Linking (Cross-reference handles, DLLs, network)
    ↓
Detection Engine (Modular detectors)
    ↓
Threat Scoring (Advanced multi-factor)
    ↓
Result Builder (Schema-compliant output)
```

```python
from backend.forensics_engine.analyzer.pipeline import create_pipeline

pipeline = create_pipeline(progress_callback=my_callback)
result = pipeline.analyze(data)  # Returns AnalysisResult
```

---

## Migration Path

### Phase 1: Transparent Integration (Complete)
The new components work alongside existing code:

1. **SchemaMapper** - Used internally by new pipeline
2. **ThreatScorer** - Called by ResultBuilder
3. **AnalysisPipeline** - Wrapped in MemoryAnalyzer with fallback

**No API changes required.**

### Phase 2: Gradual Adoption (Optional)

To use new components directly:

```python
# Direct pipeline usage
from backend.forensics_engine.analyzer.pipeline import create_pipeline
pipeline = create_pipeline(progress_callback=callback)
result = pipeline.analyze(json_data)

# Direct detector usage
from backend.forensics_engine.detectors.base_detector import DetectorRegistry
registry = DetectorRegistry.get_instance()
results = registry.run_all(artifacts)
```

### Phase 3: Full Refactoring (Future)

1. Replace legacy detectors with BaseDetector implementations
2. Remove fallback logic from analyzer.py
3. Enable pipeline as default

---

## Adding New Detectors

### Template:

```python
from backend.forensics_engine.detectors.base_detector import (
    BaseDetector, MalwareIndicator, DetectionResult,
    IndicatorSeverity, IndicatorConfidence, AttackStage,
    register_detector
)

@register_detector
class MyNewDetector(BaseDetector):
    DETECTOR_NAME = "MyNewDetector"
    SUPPORTED_ARTIFACTS = {"processes"}  # Required artifacts
    
    def detect(self, artifacts: Dict) -> DetectionResult:
        result = DetectionResult(detector_name=self.DETECTOR_NAME)
        
        processes = artifacts.get('processes', [])
        
        for proc in processes:
            # Analysis logic
            result.indicators.append(MalwareIndicator(
                indicator_type="my_indicator",
                name="My Detection",
                description="What was found",
                severity=IndicatorSeverity.HIGH,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.EXECUTION,
                mitre_tactics=["Execution"],
                mitre_techniques=["T1059"],
                pid=proc.get('pid'),
                process_name=proc.get('name'),
                detector_name=self.DETECTOR_NAME
            ))
            
        return result
```

---

## File Structure

```
backend/forensics_engine/
├── analyzer/
│   ├── analyzer.py          # Main analyzer (backward compatible)
│   ├── pipeline.py          # NEW: Analysis pipeline
│   ├── schema_mapper.py     # NEW: Flexible JSON parsing
│   ├── threat_scorer.py     # NEW: Advanced threat scoring
│   ├── schemas.py           # Data models (unchanged)
│   ├── extractors/          # Artifact extractors
│   │   ├── process_extractor.py
│   │   ├── network_extractor.py
│   │   └── ...
│   └── normalizers/
│       └── generic.py
│
├── detectors/
│   ├── base_detector.py    # NEW: Base detector framework
│   ├── example_detector.py # NEW: Example implementations
│   ├── Detector.py         # Legacy detector
│   ├── powershell_detector.py
│   ├── injection_detector.py
│   └── ...
│
└── ...
```

---

## API Compatibility

The following FastAPI routes remain unchanged:

- `POST /analyzer/upload` - File upload and analysis
- `POST /analyzer/analyze_local` - Local file analysis  
- `GET /analyzer/history` - Analysis history
- `GET /analyzer/result/{id}` - Get analysis result
- `GET /analyzer/report/{id}` - Report page

**All frontend pages work without modification.**

---

## Testing

Run the analyzer with:

```bash
# Test with sample data
python -c "
from backend.forensics_engine.analyzer.pipeline import create_pipeline

with open('tests/analyzer/test.json') as f:
    data = json.load(f)

pipeline = create_pipeline()
result = pipeline.analyze(data)
print(f'Risk Level: {result.threat_summary.risk_level}')
print(f'Score: {result.threat_summary.overall_risk_score}')
"
```

---

## Future Enhancements

Planned improvements (not implemented in this refactor):

1. **Correlation Graph Engine** - Full entity relationship tracking
2. **ML-based Detection** - Anomaly detection using trained models
3. **YARA Integration** - Rule-based scanning
4. **Threat Intelligence** - OSINT enrichment
5. **Reporting Engine** - Enhanced PDF/HTML reports

---

## Support

For questions or issues with the new architecture:
1. Check the inline documentation in each module
2. Review example_detector.py for usage patterns
3. Examine pipeline.py for integration patterns

---

*Last Updated: 2026-03-14*
*Version: 2.0.0*
