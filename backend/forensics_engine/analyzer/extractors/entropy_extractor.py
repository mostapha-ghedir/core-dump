# backend/forensics_engine/analyzer/extractors/entropy_extractor.py
from ..schemas import EntropyRegionModel
from typing import List, Dict, Any

# Field name variations for entropy/malfind regions
ENTROPY_FIELD_MAP = {
    'base_address': ['base_address', 'region_start', 'start', 'address', 'Start'],
    'end': ['end', 'region_end', 'region_stop'],
    'size': ['size', 'size_of_region', 'region_size'],
    'entropy': ['entropy', 'Entropy'],
    'protection': ['protection', 'protect', 'Protect'],
    'tag': ['tag', 'VadTag', 'type'],
    'filename': ['filename', 'file', 'FileName', 'path'],
    'pid': ['pid', 'PID', 'ProcessPid'],
    'process_name': ['process_name', 'Process', 'process', 'name'],
}


def _normalize_field(data: Dict[str, Any], canonical: str, alternatives: List[str]) -> Any:
    """Get value using canonical name or alternatives"""
    if canonical in data:
        return data[canonical]
    for alt in alternatives:
        if alt in data:
            return data[alt]
    return None


class EntropyExtractor:
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[EntropyRegionModel]:
        regions: List[EntropyRegionModel] = []
        
        # Try different possible field names for entropy regions
        entropy_data = (
            data.get("entropy_regions") or 
            data.get("malfind") or 
            data.get("entropy") or
            data.get("regions") or
            []
        )
        
        for e in entropy_data:
            try:
                if not isinstance(e, dict):
                    continue
                    
                # Get fields with alternatives
                pid = _normalize_field(e, 'pid', ENTROPY_FIELD_MAP['pid'])
                base_address = _normalize_field(e, 'base_address', ENTROPY_FIELD_MAP['base_address'])
                entropy = _normalize_field(e, 'entropy', ENTROPY_FIELD_MAP['entropy'])
                size = _normalize_field(e, 'size', ENTROPY_FIELD_MAP['size'])
                protection = _normalize_field(e, 'protection', ENTROPY_FIELD_MAP['protection'])
                filename = _normalize_field(e, 'filename', ENTROPY_FIELD_MAP['filename'])
                process_name = _normalize_field(e, 'process_name', ENTROPY_FIELD_MAP['process_name'])
                
                if pid is None or base_address is None or entropy is None:
                    continue
                    
                regions.append(EntropyRegionModel(
                    pid=pid,
                    process_name=process_name,
                    base_address=str(base_address),
                    entropy=float(entropy),
                    size=int(size) if size else None,
                    protection=str(protection) if protection else None,
                    is_suspicious=e.get("is_suspicious", entropy > 7.0 if entropy else False),
                    flags=e.get("flags", [])
                ))
            except (KeyError, TypeError, ValueError):
                continue
        return regions
