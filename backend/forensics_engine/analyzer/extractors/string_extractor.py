from ..schemas import SuspiciousStringModel, RiskLevel
from typing import List, Dict, Any

# Field name variations for suspicious strings
STRING_FIELD_MAP = {
    'value': ['value', 'string', 'str', 'data', 'content'],
    'address': ['address', 'addr', 'offset', 'Address'],
    'pid': ['pid', 'PID', 'ProcessPid'],
    'process_name': ['process_name', 'Process', 'process', 'proc_name'],
    'encoding': ['encoding', 'enc', 'type', 'Encoding'],
}


def _normalize_field(data: Dict[str, Any], canonical: str, alternatives: List[str]) -> Any:
    """Get value using canonical name or alternatives"""
    if canonical in data:
        return data[canonical]
    for alt in alternatives:
        if alt in data:
            return data[alt]
    return None


class StringExtractor:
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[SuspiciousStringModel]:
        strings: List[SuspiciousStringModel] = []
        
        # Try different possible field names
        strings_data = (
            data.get("suspicious_strings") or 
            data.get("strings") or 
            data.get("string") or
            data.get("string_dump") or
            []
        )
        
        # Handle case where the field is a single string
        if isinstance(strings_data, str):
            strings_data = [strings_data]
        
        for s in strings_data:
            try:
                # Handle both string and dict formats
                if isinstance(s, str):
                    strings.append(SuspiciousStringModel(
                        value=s,
                        severity=RiskLevel.MEDIUM,
                        is_suspicious=False,
                        flags=[]
                    ))
                elif isinstance(s, dict):
                    value = _normalize_field(s, 'value', STRING_FIELD_MAP['value'])
                    if value is None:
                        continue
                        
                    strings.append(SuspiciousStringModel(
                        pid=_normalize_field(s, 'pid', STRING_FIELD_MAP['pid']),
                        process_name=_normalize_field(s, 'process_name', STRING_FIELD_MAP['process_name']),
                        value=str(value),
                        address=_normalize_field(s, 'address', STRING_FIELD_MAP['address']),
                        encoding=_normalize_field(s, 'encoding', STRING_FIELD_MAP['encoding']),
                        severity=s.get("severity", RiskLevel.MEDIUM),
                        is_suspicious=s.get("is_suspicious", False),
                        flags=s.get("flags", [])
                    ))
            except (KeyError, TypeError):
                continue
        return strings