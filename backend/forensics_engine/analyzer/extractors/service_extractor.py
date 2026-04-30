# Service Extractor - Extract Windows Services for persistence detection
from typing import List, Dict, Any
from ..schemas import FilelessIndicatorModel, RiskLevel

class ServiceExtractor:
    """Extract Windows services and their configurations"""
    
    # Suspicious service names/paths
    SUSPICIOUS_SERVICE_NAMES = [
        "mimikatz", "kiwi", "metasploit", "cobalt", "beacon",
        "nc", "netcat", "psexec", "remotesvc"
    ]
    
    SUSPICIOUS_PATHS = [
        "\\temp\\", "\\tmp\\", "\\appdata\\",
        "\\\\", "/tmp/", "/var/"
    ]
    
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[FilelessIndicatorModel]:
        """Extract service-based persistence indicators"""
        indicators = []
        
        services = data.get("services", [])
        
        for svc in services:
            try:
                name = svc.get("name", "").lower()
                display_name = svc.get("display_name", "").lower()
                path = svc.get("path", "").lower()
                state = svc.get("state", "")
                
                # Check suspicious names
                is_suspicious = any(s in name or s in display_name for s in ServiceExtractor.SUSPICIOUS_SERVICE_NAMES)
                
                # Check suspicious paths
                is_path_suspicious = any(p in path for p in ServiceExtractor.SUSPICIOUS_PATHS)
                
                if is_suspicious or is_path_suspicious:
                    indicators.append(FilelessIndicatorModel(
                        pid=svc.get("pid", 0),
                        process_name=name,
                        indicator_type="service_persistence",
                        description=f"Suspicious service detected: {name}",
                        persistence_location=f"Windows Service: {name}",
                        registry_key=svc.get("registry_key", ""),
                        severity=RiskLevel.HIGH,
                        is_suspicious=True,
                        flags=["service", "persistence"]
                    ))
                    
            except Exception as e:
                continue
        
        return indicators
