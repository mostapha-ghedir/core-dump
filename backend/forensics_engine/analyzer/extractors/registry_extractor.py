# Registry Extractor - Extract Windows Registry artifacts
from typing import List, Dict, Any
from ..schemas import FilelessIndicatorModel, RiskLevel

class RegistryExtractor:
    """Extract registry artifacts for persistence detection"""
    
    # Suspicious registry keys for persistence
    SUSPICIOUS_KEYS = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        r"HKLM\SYSTEM\CurrentControlSet\Services",
    ]
    
    # Known malware registry patterns
    MALICIOUS_PATTERNS = [
        r"AppInit_DLLs",
        r"SecurityProviders",
        r"Shell",
        r"UserInit",
        r"VMApplet",
        r"SystemSet",
    ]
    
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[FilelessIndicatorModel]:
        """Extract registry persistence indicators"""
        indicators = []
        
        # Check for registry data in input
        registry_data = data.get("registry_keys", [])
        
        for reg in registry_data:
            try:
                key_path = reg.get("key_path", "")
                value_name = reg.get("value_name", "")
                value_data = reg.get("value_data", "")
                
                # Check if it's a suspicious key
                is_suspicious = any(s in key_path for s in RegistryExtractor.SUSPICIOUS_KEYS)
                
                # Check for malicious patterns
                is_malicious = any(p in key_path or p in value_name for p in RegistryExtractor.MALICIOUS_PATTERNS)
                
                if is_suspicious or is_malicious:
                    indicators.append(FilelessIndicatorModel(
                        pid=reg.get("pid", 0),
                        process_name=reg.get("process_name", "unknown"),
                        indicator_type="registry_persistence",
                        description=f"Suspicious registry key: {key_path}\\{value_name}",
                        persistence_location=key_path,
                        registry_key=f"{key_path}\\{value_name}",
                        severity=RiskLevel.HIGH if is_malicious else RiskLevel.MEDIUM,
                        is_suspicious=True,
                        flags=["registry", "persistence"]
                    ))
            except Exception as e:
                continue
        
        return indicators
