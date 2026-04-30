from typing import Dict, Any
from backend.forensics_engine.analyzer.schemas  import ErrorResponse, AnalysisStatus, ErrorCode

class JSONValidator:
    """Validates input JSON data for memory analysis.
    
    Enhanced with support for new Phase 2 data types.
    """
    # Required keys (at least one must be present)
    REQUIRED_KEYS = ["processes"]
    
    # Optional advanced keys (Phase 2 enhancement)
    OPTIONAL_KEYS = [
        "network_connections",
        "dlls", 
        "entropy_regions",
        "suspicious_strings",
        # New Phase 2 keys
        "vad_regions",
        "threads",
        "psscan",
        "hidden_processes",
        "ssdt",
        "timers",
        "drivers",
        "pool_tags",
        "scheduled_tasks",
        "wmi_subscriptions",
        "netscan_sockets",
        "network_sockets",
        "dns_cache",
        "arp_cache",
        "services",
        "autoruns",
        "registry",
        "registry_keys",
        "handles",
        "modules",
        "callbacks",
        "shimcache",
        "userassist",
        "ldrmodules",
        "privileges",
        "timeline",
        "mft",
        "idt",
        "gdt",
        "modscan",
        "filescan",
        "yarascan",
        "mbrscan",
    ]

    @staticmethod
    def validate(data: Dict[str, Any]) -> None:
        """
        Validates the input JSON data.
        
        Raises:
            ValueError: If required keys are missing or data is invalid
        """
        if not isinstance(data, dict):
            raise ValueError("JSON must be a dict")
        
        # Check for at least one required key
        has_required = any(k in data for k in JSONValidator.REQUIRED_KEYS)
        if not has_required:
            raise ValueError(f"At least one of these keys is required: {JSONValidator.REQUIRED_KEYS}")
        
        # Validate that known keys have correct types
        for key in data:
            if key.startswith('_'):  # Skip internal keys
                continue
                
            if not isinstance(data[key], (list, dict)):
                # Allow non-list/dict values for certain keys
                if key not in ['source_file', 'file_path']:
                    raise ValueError(f"Key '{key}' must be a list or dict, got {type(data[key]).__name__}")

    @staticmethod
    def validate_extended(data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validates and enriches data with defaults for missing optional keys.
        
        Returns:
            Dict with all expected keys present (with empty defaults)
        """
        # First do basic validation
        JSONValidator.validate(data)
        
        # Ensure optional keys exist with defaults
        for key in JSONValidator.OPTIONAL_KEYS:
            if key not in data:
                data[key] = []
        
        return data