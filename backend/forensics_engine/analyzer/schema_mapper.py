# backend/forensics_engine/analyzer/schema_mapper.py
"""
Flexible Schema Mapper for Memory Analysis

This module provides dynamic detection of equivalent JSON collections
across different memory forensics tools (Volatility, Rekall, etc.)

Instead of relying only on "processes", the system detects:
- process, processes, proc, procs, process_list, pslist, processus

Author: Memory Analyzer Team
"""

from typing import Dict, List, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
import logging

logger = logging.getLogger(__name__)


# ==========================================================
# SCHEMA MAPPING CONFIGURATION
# ==========================================================

@dataclass
class FieldMapping:
    """Represents a field mapping configuration"""
    canonical_name: str  # The standard name we use internally
    aliases: List[str]   # Alternative names found in JSON
    required: bool = False
    field_type: str = "list"  # list, dict, string, int


class SchemaMapper:
    """
    Maps flexible JSON schemas to canonical internal schema.
    
    This handles variations from different memory forensics tools:
    - Volatility: processes, network_connections, dlls
    - Rekall: proc, netscan, modules
    - Custom JSON exports with various naming conventions
    """
    
    # Canonical field definitions with all known aliases
    CANONICAL_FIELDS = {
        # Process-related
        "processes": FieldMapping(
            canonical_name="processes",
            aliases=["process", "processes", "proc", "procs", "process_list", "pslist", 
                     "processus", "task_list", "procs", "proc_list", "pslist_results"],
            required=True
        ),
        # Network-related
        "network_connections": FieldMapping(
            canonical_name="network_connections",
            aliases=["network", "network_connections", "netscan", "connections", 
                     "network_conns", "conns", "sockets", "network_connections_list"],
            required=False
        ),
        # DLL-related
        "dlls": FieldMapping(
            canonical_name="dlls",
            aliases=["dll", "dlls", "modules", "ldrmodules", "dll_list", 
                     "loaded_modules", "module_list"],
            required=False
        ),
        # Handles
        "handles": FieldMapping(
            canonical_name="handles",
            aliases=["handles", "handle", "object_types", "handles_list", 
                     "handles_dump", "handles_data"],
            required=False
        ),
        # Services
        "services": FieldMapping(
            canonical_name="services",
            aliases=["services", "service", "svcscan", "service_list", 
                     "windows_services", "service_scan"],
            required=False
        ),
        # Registry
        "registry_keys": FieldMapping(
            canonical_name="registry_keys",
            aliases=["registry_keys", "registry", "regkeys", "registry_keys_list",
                     "hivelist", "regdump", "registry_dump"],
            required=False
        ),
        # Autoruns
        "autoruns": FieldMapping(
            canonical_name="autoruns",
            aliases=["autoruns", "autorun", "autorunsc", "startup_items",
                     "startup_entries", "run_keys"],
            required=False
        ),
        # Entropy
        "entropy_regions": FieldMapping(
            canonical_name="entropy_regions",
            aliases=["entropy", "entropy_regions", "malfind", "vad", "vad_info",
                     "memory_regions", "high_entropy", "regions"],
            required=False
        ),
        # Strings
        "suspicious_strings": FieldMapping(
            canonical_name="suspicious_strings",
            aliases=["suspicious_strings", "strings", "string_list", "string_dump",
                     "memory_strings", "extracted_strings", "string"],
            required=False
        ),
        # Network scan results (psscan for hidden processes)
        "psscan_results": FieldMapping(
            canonical_name="psscan_results",
            aliases=["psscan", "psscan_results", "psscan_data", "process_scan",
                     "raw_processes", "hidden_process_scan"],
            required=False
        ),
        # Direct psscan for backward compatibility
        "psscan": FieldMapping(
            canonical_name="psscan_results",
            aliases=[],
            required=False
        ),
        # LdrModules for hidden DLL detection
        "ldrmodules": FieldMapping(
            canonical_name="ldrmodules",
            aliases=["ldrmodules", "ldrmodules_data", "hidden_modules",
                     "unlinked_dlls", "ldr_data"],
            required=False
        ),
        # ShimCache (Application Compatibility Cache)
        "shimcache": FieldMapping(
            canonical_name="shimcache",
            aliases=["shimcache", "appcompatcache", "shim_cache"],
            required=False
        ),
        # UserAssist (GUI Program Execution)
        "userassist": FieldMapping(
            canonical_name="userassist",
            aliases=["userassist", "user_assist"],
            required=False
        ),
        # Kernel Modules
        "modules": FieldMapping(
            canonical_name="modules",
            aliases=["modules", "kernel_modules", "drivers_list"],
            required=False
        ),
        # System Callbacks
        "callbacks": FieldMapping(
            canonical_name="callbacks",
            aliases=["callbacks", "system_callbacks", "notify_routines"],
            required=False
        ),
         "timeline_events": FieldMapping(
            canonical_name="timeline_events",
            aliases=["timeline_events", "events"],
            required=False
        ),

        # IDT (Interrupt Descriptor Table)
        "idt": FieldMapping(
            canonical_name="idt",
            aliases=["idt", "idt_table", "interrupt_table"],
            required=False
        ),
        # GDT (Global Descriptor Table)
        "gdt": FieldMapping(
            canonical_name="gdt",
            aliases=["gdt", "gdt_table", "global_descriptor_table"],
            required=False
        ),
        # Privileges (User Rights)
        "privileges": FieldMapping(
            canonical_name="privileges",
            aliases=["privileges", "privs", "process_privileges"],
            required=False
        ),
        # MFT (Master File Table)
        "mft": FieldMapping(
            canonical_name="mft",
            aliases=["mft", "mftscan", "mft_entries", "files_mft"],
            required=False
        ),
        # Additional common fields
        "cmdline": FieldMapping(
            canonical_name="cmdline",
            aliases=["cmdline", "command_line", "commandline", "cmd"],
            required=False
        ),
        # VAD regions for memory analysis
        "vad_regions": FieldMapping(
            canonical_name="vad_regions",
            aliases=["vad_regions", "vad", "vadinfo", "memory_regions", "virtual_address_descriptors"],
            required=False
        ),
        # Thread information
        "threads": FieldMapping(
            canonical_name="threads",
            aliases=["threads", "thread_info", "thread_list", "psthread"],
            required=False
        ),
        # Raw Timeline (from Timeliner plugin)
        "timeline": FieldMapping(
            canonical_name="timeline",
            aliases=["timeline", "timeliner", "events_raw"],
            required=False
        ),
        # Timeline events
        "timeline_events": FieldMapping(
            canonical_name="timeline_events",
            aliases=["timeline_events", "timeline", "attack_timeline", "events_timeline"],
            required=False
        ),
        # Crypto materials
        "crypto_materials": FieldMapping(
            canonical_name="crypto_materials",
            aliases=["crypto_materials", "crypto", "credentials", "keys", "passwords"],
            required=False
        ),
        # ModScan - Hidden Modules
        "modscan": FieldMapping(
            canonical_name="modscan",
            aliases=["modscan", "hidden_modules", "modules_hidden", "ldrmodules"],
            required=False
        ),
        # FileScan - File Objects
        "filescan": FieldMapping(
            canonical_name="filescan",
            aliases=["filescan", "file_objects", "files", "objscan"],
            required=False
        ),
        # YaraScan - YARA Matches
        "yarascan": FieldMapping(
            canonical_name="yarascan",
            aliases=["yarascan", "yara_matches", "yararesults", "yara"],
            required=False
        ),
        # MBRScan - Bootkit Detection
        "mbrscan": FieldMapping(
            canonical_name="mbrscan",
            aliases=["mbrscan", "mbr", "bootkit", "boot_record"],
            required=False
        ),
        # SSDT - System Service Descriptor Table
        "ssdt": FieldMapping(
            canonical_name="ssdt",
            aliases=["ssdt", "ssdt_hooks", "system_service_descriptor_table", "ssdt_entries"],
            required=False
        ),
        # Drivers - Kernel Drivers
        "drivers": FieldMapping(
            canonical_name="drivers",
            aliases=["drivers", "kernel_drivers", "driverscan"],
            required=False
        ),
        # Timers - Kernel Timers
        "timers": FieldMapping(
            canonical_name="timers",
            aliases=["timers", "kernel_timers"],
            required=False
        ),
        # Pool Tags
        "pool_tags": FieldMapping(
            canonical_name="pool_tags",
            aliases=["pool_tags", "pooltag", "pool_tracker"],
            required=False
        ),
        # Scheduled Tasks
        "scheduled_tasks": FieldMapping(
            canonical_name="scheduled_tasks",
            aliases=["scheduled_tasks", "tasks", "schtasks"],
            required=False
        ),
        # WMI Subscriptions
        "wmi_subscriptions": FieldMapping(
            canonical_name="wmi_subscriptions",
            aliases=["wmi_subscriptions", "wmi", "wmi_events"],
            required=False
        ),
        # Network Sockets (Listening)
        "netscan_sockets": FieldMapping(
            canonical_name="netscan_sockets",
            aliases=["netscan_sockets", "network_sockets", "listening_ports"],
            required=False
        ),
        # DNS Cache
        "dns_cache": FieldMapping(
            canonical_name="dns_cache",
            aliases=["dns_cache", "dns", "dnscache"],
            required=False
        ),
        # ARP Cache
        "arp_cache": FieldMapping(
            canonical_name="arp_cache",
            aliases=["arp_cache", "arp", "arpcache"],
            required=False
        ),
        # Environment Variables
        "environment_variables": FieldMapping(
            canonical_name="environment_variables",
            aliases=["environment_variables", "env_vars", "environment"],
            required=False
        ),
    }
    
    def __init__(self):
        """Initialize the schema mapper with reverse lookup maps"""
        self._alias_to_canonical: Dict[str, str] = {}
        self._build_reverse_map()
        
    def _build_reverse_map(self) -> None:
        """Build reverse lookup from aliases to canonical names"""
        for canonical, mapping in self.CANONICAL_FIELDS.items():
            # Map canonical name itself
            self._alias_to_canonical[canonical.lower()] = canonical
            # Map all aliases
            for alias in mapping.aliases:
                self._alias_to_canonical[alias.lower()] = canonical
                
    def detect_schema(self, data: Dict[str, Any]) -> Dict[str, List[str]]:
        """
        Detect which fields are available in the input data.
        
        Returns a dict mapping canonical names to list of detected aliases
        """
        detected: Dict[str, List[str]] = {}
        
        for key in data.keys():
            key_lower = key.lower()
            if key_lower in self._alias_to_canonical:
                canonical = self._alias_to_canonical[key_lower]
                if canonical not in detected:
                    detected[canonical] = []
                detected[canonical].append(key)
                
        return detected
    
    def get_field(self, data: Dict[str, Any], canonical_name: str) -> Optional[Any]:
        """
        Get a field by its canonical name, trying all known aliases.
        
        Returns the first matching field value or None if not found.
        """
        if canonical_name not in self.CANONICAL_FIELDS:
            logger.warning(f"Unknown canonical field: {canonical_name}")
            return None
            
        mapping = self.CANONICAL_FIELDS[canonical_name]
        
        # Try canonical name first
        if canonical_name in data:
            return data[canonical_name]
            
        # Try all aliases
        for alias in mapping.aliases:
            if alias in data:
                return data[alias]
                
        return None
        
    def get_field_with_fallback(self, data: Dict[str, Any], canonical_name: str, 
                                 default: Any = None) -> Any:
        """
        Get a field with a default fallback value.
        """
        value = self.get_field(data, canonical_name)
        return value if value is not None else default
        
    def extract_collection(self, data: Dict[str, Any], canonical_name: str, 
                          expected_type: type = list) -> List[Any]:
        """
        Extract a collection field, returning empty list if not found or wrong type.
        """
        value = self.get_field(data, canonical_name)
        
        if value is None:
            return []
            
        if not isinstance(value, expected_type):
            logger.warning(f"Field {canonical_name} has unexpected type: {type(value)}")
            return []
            
        return value
        
    def validate_required_fields(self, data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """
        Validate that all required fields are present.
        
        Returns (is_valid, list_of_missing_fields)
        """
        missing = []
        
        for canonical_name, mapping in self.CANONICAL_FIELDS.items():
            if mapping.required:
                value = self.get_field(data, canonical_name)
                if value is None:
                    missing.append(canonical_name)
                    
        return len(missing) == 0, missing
        
    def normalize(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize input data to use canonical field names.
        
        Creates a new dict with canonical names, preserving all data.
        """
        normalized = {}
        detected = self.detect_schema(data)
        
        for canonical_name, aliases in detected.items():
            # Use the first alias found as the source
            source_key = aliases[0]
            normalized[canonical_name] = data[source_key]
            
        return normalized
        
    @staticmethod
    def get_collection_variants(field_name: str) -> List[str]:
        """Get all known variants of a field name"""
        if field_name in SchemaMapper.CANONICAL_FIELDS:
            return [field_name] + SchemaMapper.CANONICAL_FIELDS[field_name].aliases
        return [field_name]


# ==========================================================
# ARTIFACT LINKER
# ==========================================================

class ArtifactLinker:
    """
    Links related artifacts across different data sources.
    
    For example:
    - Links handles to their parent processes by PID
    - Links DLLs to their parent processes
    - Links network connections to processes
    """
    
    @staticmethod
    def link_process_handles(processes: List[Dict], handles: List[Dict]) -> List[Dict]:
        """
        Link handles to their parent processes.
        
        Adds 'handles' list to each process dict.
        """
        if not processes or not handles:
            return processes
            
        # Build PID lookup
        proc_by_pid = {p.get('pid'): p for p in processes}
        
        # Group handles by PID
        handles_by_pid: Dict[int, List[Dict]] = {}
        for h in handles:
            pid = h.get('pid')
            if pid and pid in proc_by_pid:
                if pid not in handles_by_pid:
                    handles_by_pid[pid] = []
                handles_by_pid[pid].append(h)
                
        # Attach handles to processes
        for proc in processes:
            pid = proc.get('pid')
            if pid in handles_by_pid:
                proc['handles'] = handles_by_pid[pid]
            else:
                proc['handles'] = proc.get('handles', [])
                
        return processes
        
    @staticmethod
    def link_process_dlls(processes: List[Dict], dlls: List[Dict]) -> List[Dict]:
        """
        Link DLLs to their parent processes.
        """
        if not processes or not dlls:
            return processes
            
        proc_by_pid = {p.get('pid'): p for p in processes}
        
        for dll in dlls:
            pid = dll.get('pid')
            if pid in proc_by_pid:
                if 'dlls' not in proc_by_pid[pid]:
                    proc_by_pid[pid]['dlls'] = []
                proc_by_pid[pid]['dlls'].append(dll)
                
        return processes
        
    @staticmethod
    def link_process_network(processes: List[Dict], network: List[Dict]) -> List[Dict]:
        """
        Link network connections to their parent processes.
        """
        if not processes or not network:
            return processes
            
        proc_by_pid = {p.get('pid'): p for p in processes}
        
        for conn in network:
            pid = conn.get('pid')
            if pid in proc_by_pid:
                if 'network_connections' not in proc_by_pid[pid]:
                    proc_by_pid[pid]['network_connections'] = []
                proc_by_pid[pid]['network_connections'].append(conn)
                
        return processes


# ==========================================================
# FACTORY
# ==========================================================

def create_schema_mapper() -> SchemaMapper:
    """Factory function to create a schema mapper instance"""
    return SchemaMapper()
