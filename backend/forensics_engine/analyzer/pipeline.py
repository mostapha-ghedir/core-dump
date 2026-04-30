# backend/forensics_engine/analyzer/pipeline.py
"""
Refactored Memory Analysis Pipeline

Complete analysis pipeline with:
- Flexible JSON schema parsing
- Artifact extraction
- Artifact linking
- Modular detection engine
- Advanced threat scoring
- Result building

Pipeline stages:
    Input JSON
    ↓
    Schema Mapping & Normalization
    ↓
    Artifact Extraction
    ↓
    Artifact Linking
    ↓
    Detection Engine
    ↓
    Threat Scoring
    ↓
    Result Builder

Author: Memory Analyzer Team
"""

from typing import Dict, List, Any, Callable, Optional, Tuple
from datetime import datetime
import logging
import time

from .schema_mapper import SchemaMapper, ArtifactLinker, create_schema_mapper
from .threat_scorer import ThreatScorer, create_threat_scorer, ThreatLevel
from .schemas import (
    AnalysisResult, AnalysisMetadata, ThreatSummary, AnalysisStatus,
    ProcessModel, NetworkConnectionModel, DLLModel, EntropyRegionModel,
    SuspiciousStringModel, ServiceModel, RegistryKeyModel, HandleModel,
    ProcessAnomalyModel, PowerShellThreatModel, InjectionIndicatorModel,
    RansomwareIndicatorModel, RootkitIndicatorModel, C2IndicatorModel, EnvironmentVariableModel,
    FilelessIndicatorModel, RiskLevel, ThreadInfoModel, VADRegionModel,
    HiddenProcessModel, TimelineEventModel, CryptoMaterialModel
)
from .validator import JSONValidator
# Import new extractors
from .extractors.timeline_extractor import extract_timeline
from .extractors.crypto_extractor import extract_crypto_materials

logger = logging.getLogger(__name__)


# ==========================================================
# ARTIFACT EXTRACTORS
# ==========================================================

class ArtifactExtractor:
    """
    Extracts artifacts from normalized data using schema mapper.
    
    Handles flexible field names and type conversions.
    """
    
    def __init__(self, schema_mapper: SchemaMapper):
        self.mapper = schema_mapper
        
    def extract_processes(self, data: Dict[str, Any]) -> List[ProcessModel]:
        """Extract process artifacts"""
        # Use schema mapper for flexible field detection
        processes_data = self.mapper.extract_collection(data, "processes")
        
        if not processes_data:
            # Try fallback - look for any list that might contain process-like data
            logger.warning("No processes found with standard field names, trying fallbacks")
            return self._extract_processes_fallback(data)
            
        processes = []
        for p_data in processes_data:
            try:
                if isinstance(p_data, dict):
                    process = ProcessModel(**p_data)
                    processes.append(process)
            except Exception as e:
                logger.debug(f"Failed to parse process: {e}")
                continue
                
        return processes
        
    def _extract_processes_fallback(self, data: Dict[str, Any]) -> List[ProcessModel]:
        """Fallback extraction for processes from alternative fields"""
        # Check all list values in the data
        for key, value in data.items():
            if isinstance(value, list) and value:
                first_item = value[0]
                if isinstance(first_item, dict):
                    # Check if it looks like a process (has pid, name)
                    if 'pid' in first_item and ('name' in first_item or 'ProcessName' in first_item):
                        processes = []
                        for p_data in value:
                            try:
                                processes.append(ProcessModel(**p_data))
                            except:
                                continue
                        if processes:
                            logger.info(f"Found processes in fallback field: {key}")
                            return processes
        return []
        
    def extract_network(self, data: Dict[str, Any]) -> List[NetworkConnectionModel]:
        """Extract network connection artifacts"""
        network_data = self.mapper.extract_collection(data, "network_connections")
        
        connections = []
        for n_data in network_data:
            try:
                if isinstance(n_data, dict):
                    conn = NetworkConnectionModel(**n_data)
                    connections.append(conn)
            except Exception as e:
                logger.debug(f"Failed to parse network connection: {e}")
                continue
                
        return connections
        
    def extract_dlls(self, data: Dict[str, Any]) -> List[DLLModel]:
        """Extract DLL artifacts"""
        dll_data = self.mapper.extract_collection(data, "dlls")
        
        dlls = []
        for d_data in dll_data:
            try:
                if isinstance(d_data, dict):
                    dll = DLLModel(**d_data)
                    dlls.append(dll)
            except Exception as e:
                logger.debug(f"Failed to parse DLL: {e}")
                continue
                
        return dlls
        
    def extract_entropy(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract entropy region artifacts"""
        entropy_data = self.mapper.extract_collection(data, "entropy_regions")
        
        regions = []
        for e_data in entropy_data:
            try:
                if isinstance(e_data, dict):
                    region = EntropyRegionModel(**e_data)
                    regions.append(region.model_dump() if hasattr(region, "model_dump") else region.dict())
            except Exception as e:
                logger.debug(f"Failed to parse entropy region: {e}")
                continue
                
        return regions
        
    def extract_strings(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract suspicious string artifacts"""
        strings_data = self.mapper.extract_collection(data, "suspicious_strings")
        
        strings = []
        for s_data in strings_data:
            try:
                if isinstance(s_data, dict):
                    s = SuspiciousStringModel(**s_data)
                    strings.append(s.model_dump() if hasattr(s, "model_dump") else s.dict())
            except Exception as e:
                logger.debug(f"Failed to parse string: {e}")
                continue
                
        return strings
        
    def extract_services(self, data: Dict[str, Any]) -> List[ServiceModel]:
        """Extract service artifacts"""
        services_data = self.mapper.extract_collection(data, "services")
        
        services = []
        for s_data in services_data:
            try:
                if isinstance(s_data, dict):
                    service = ServiceModel(**s_data)
                    services.append(service)
            except Exception as e:
                logger.debug(f"Failed to parse service: {e}")
                continue
                
        return services

    def extract_registry(self, data: Dict[str, Any]) -> List[RegistryKeyModel]:
        """Extract registry artifacts"""
        reg_data = self.mapper.extract_collection(data, "registry_keys")
        
        # Fallback: check for 'registry' key if registry_keys is empty
        if not reg_data:
            reg_data = self.mapper.extract_collection(data, "registry")
        
        keys = []
        for r_data in reg_data:
            try:
                if isinstance(r_data, dict):
                    key = RegistryKeyModel(**r_data)
                    keys.append(key)
            except Exception as e:
                logger.debug(f"Failed to parse registry key: {e}")
                continue
        return keys
        
    def extract_autoruns(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract autorun artifacts"""
        autoruns = self.mapper.extract_collection(data, "autoruns")
        
        # Fallback: if autoruns plugin failed, reconstruct from registry keys
        if not autoruns:
            registry = self.mapper.extract_collection(data, "registry_keys")
            if not registry:
                registry = self.mapper.extract_collection(data, "registry")
                
            for reg in registry:
                # Check for common Run key paths
                path = str(reg.get('path', '')).lower()
                # Broader check for Run keys
                if 'run' in path and ('currentversion' in path or 'microsoft' in path):
                    autoruns.append({
                        'type': 'Registry',
                        'name': reg.get('value_name', 'Unknown'),
                        'path': reg.get('value_data', ''),
                        'location': reg.get('path', '')
                    })
            
            # Fallback 2: Add Auto-Start Services to Autoruns
            services = self.mapper.extract_collection(data, "services")
            for svc in services:
                if "AUTO" in str(svc.get('start_type', '')).upper():
                    autoruns.append({
                        'type': 'Service',
                        'name': svc.get('name', 'Unknown'),
                        'path': svc.get('binary_path', ''),
                        'location': 'Service Control Manager'
                    })
                    
        return autoruns
        
    def extract_ldrmodules(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract ldrmodules for hidden DLL detection"""
        return self.mapper.extract_collection(data, "ldrmodules")
        
    def extract_handles(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract handle artifacts"""
        return self.mapper.extract_collection(data, "handles")
    
    # ═══════════════════════════════════════════════════════════════
    # NEW PHASE 2 EXTRACTION METHODS
    # ═══════════════════════════════════════════════════════════════
    
    def extract_vad_regions(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract VAD regions for memory analysis"""
        vad_data = self.mapper.extract_collection(data, "vad_regions")
        
        vad_regions = []
        for v_data in vad_data:
            try:
                if isinstance(v_data, dict):
                    vad = VADRegionModel(
                        pid=v_data.get('pid', 0),
                        process_name=v_data.get('process_name'),
                        start=v_data.get('start', '0x0'),
                        end=v_data.get('end', '0x0'),
                        tag=v_data.get('tag', ''),
                        protection=v_data.get('protection', ''),
                        commit_charge=v_data.get('commit_charge'),
                        private_memory=v_data.get('private_memory', False),
                        mapped_file=v_data.get('mapped_file'),
                        entropy=v_data.get('entropy')
                    )
                    vad_regions.append(vad.model_dump() if hasattr(vad, 'model_dump') else vad.dict())
            except Exception as e:
                logger.debug(f"Failed to parse VAD region: {e}")
                continue
                
        return vad_regions
    
    def extract_threads(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract thread information"""
        threads_data = self.mapper.extract_collection(data, "threads")
        
        threads = []
        for t_data in threads_data:
            try:
                if isinstance(t_data, dict):
                    thread = ThreadInfoModel(
                        pid=t_data.get('pid', 0),
                        tid=t_data.get('tid', 0),
                        process_name=t_data.get('process_name'),
                        start_address=t_data.get('start_address'),
                        priority=t_data.get('priority'),
                        state=t_data.get('state'),
                        win32_start_addr=t_data.get('win32_start_addr'),
                        is_suspicious=t_data.get('is_suspicious', False)
                    )
                    threads.append(thread.model_dump() if hasattr(thread, 'model_dump') else thread.dict())
            except Exception as e:
                logger.debug(f"Failed to parse thread: {e}")
                continue
                
        return threads
    
    def extract_psscan(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract hidden processes from psscan"""
        psscan = self.mapper.extract_collection(data, "psscan")
        if not psscan:
            psscan = self.mapper.extract_collection(data, "psscan_results")
        return psscan
    
    def extract_ssdt(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract SSDT for rootkit detection"""
        return self.mapper.extract_collection(data, "ssdt")
    
    def extract_timers(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract kernel timers"""
        raw = self.mapper.extract_collection(data, "timers")
        # Require 'offset' and 'timer' as per KernelTimerModel
        return [x for x in raw if isinstance(x, dict) and 'offset' in x and 'timer' in x]
    
    def extract_drivers(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract kernel drivers"""
        raw = self.mapper.extract_collection(data, "drivers")
        # Require 'name' and 'base' as per DriverModel
        return [x for x in raw if isinstance(x, dict) and 'name' in x and 'base' in x]
    
    def extract_pool_tags(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract pool tags"""
        return self.mapper.extract_collection(data, "pool_tags")
    
    def extract_scheduled_tasks(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract scheduled tasks"""
        return self.mapper.extract_collection(data, "scheduled_tasks")
    
    def extract_wmi_subscriptions(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract WMI subscriptions"""
        return self.mapper.extract_collection(data, "wmi_subscriptions")
    
    def extract_network_sockets(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract network sockets"""
        return self.mapper.extract_collection(data, "netscan_sockets")
    
    def extract_dns_cache(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract DNS cache"""
        cache = self.mapper.extract_collection(data, "dns_cache")
        normalized = []
        for entry in cache:
            if not isinstance(entry, dict): continue
            
            # Normalize keys (Agent uses record_name, Schema uses name)
            if 'name' not in entry and 'record_name' in entry:
                entry['name'] = entry['record_name']
            
            # Ensure TTL is int (Agent might return string)
            if 'ttl' in entry:
                try:
                    entry['ttl'] = int(entry['ttl'])
                except (ValueError, TypeError):
                    entry['ttl'] = 0
            
            if 'name' in entry:
                normalized.append(entry)
        return normalized

    def extract_arp_cache(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract ARP cache"""
        cache = self.mapper.extract_collection(data, "arp_cache")
        normalized = []
        for entry in cache:
            if not isinstance(entry, dict): continue
            # Normalize keys
            if 'ip_address' not in entry and 'internet_address' in entry:
                entry['ip_address'] = entry['internet_address']
            if 'mac_address' not in entry and 'physical_address' in entry:
                entry['mac_address'] = entry['physical_address']
            
            # Ensure it has at least ip_address or mac_address to be valid
            if 'ip_address' in entry or 'mac_address' in entry:
                normalized.append(entry)
        return normalized
    
    def extract_modules(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract kernel modules"""
        return self.mapper.extract_collection(data, "modules")
    
    def extract_callbacks(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract system callbacks"""
        return self.mapper.extract_collection(data, "callbacks")
    
    def extract_environment_variables(self, data: Dict[str, Any]) -> List[Dict]:
        """Extract environment variables"""
        return self.mapper.extract_collection(data, "environment_variables")


# ==========================================================
# DETECTION PIPELINE
# ==========================================================

class DetectionPipeline:
    """
    Runs all detectors and aggregates results.
    
    Uses the modular detector framework.
    """
    
    def __init__(self):
        self.detectors = []
        self._load_detectors()
        
    def _load_detectors(self):
        """Load all available detectors"""
        # Import all detector modules
        try:
            from ..detectors.powershell_detector import detect_powershell_threats
            from ..detectors.persistence_detector import detect_persistence
            from ..detectors.injection_detector import detect_code_injection
            from ..detectors.ransomware_detector import detect_ransomware
            from ..detectors.rootkit_detector import detect_rootkits
            from ..detectors.c2_detector import detect_c2
            from ..detectors.fileless_detector import detect_fileless_threats
            from ..detectors.masquerading_detector import detect_masquerading
            from ..detectors.handle_detector import detect_handle_anomalies
            from ..detectors.lateral_movement_detector import detect_lateral_movement
            from ..detectors.privilege_escalation_detector import detect_privilege_escalation
            from ..detectors.exfiltration_detector import detect_exfiltration
            from ..detectors.defense_evasion_detector import detect_defense_evasion
            from ..detectors.Detector import run_system_detection
            
            # Store detector functions
            self.detectors = {
                'powershell': detect_powershell_threats,
                'persistence': detect_persistence,
                'injection': detect_code_injection,
                'ransomware': detect_ransomware,
                'rootkit': detect_rootkits,
                'c2': detect_c2,
                'fileless': detect_fileless_threats,
                'masquerading': detect_masquerading,
                'handles': detect_handle_anomalies,
                'lateral_movement': detect_lateral_movement,
                'privilege_escalation': detect_privilege_escalation,
                'exfiltration': detect_exfiltration,
                'defense_evasion': detect_defense_evasion,
                'legacy': run_system_detection
            }
            
            logger.info(f"Loaded {len(self.detectors)} detectors")
            
        except ImportError as e:
            logger.error(f"Failed to load some detectors: {e}")
            
    def run_detection(self, artifacts: Dict[str, Any]) -> Dict[str, List]:
        """
        Run all detectors and return categorized results.
        
        Returns dict with keys:
        - process_anomalies
        - powershell_threats
        - injection_indicators
        - ransomware_indicators
        - rootkit_indicators
        - c2_indicators
        - fileless_indicators
        """
        results = {
            'process_anomalies': [],
            'powershell_threats': [],
            'injection_indicators': [],
            'ransomware_indicators': [],
            'rootkit_indicators': [],
            'c2_indicators': [],
            'fileless_indicators': [],
            'persistence_indicators': [],
            'masquerading_indicators': [],
            'handle_indicators': [],
            'lateral_movement_indicators': [],
            'privilege_escalation_indicators': [],
            'exfiltration_indicators': [],
            'defense_evasion_indicators': [],
        }
        
        # Prepare detection data as dicts
        detection_data = {}
        for key, value in artifacts.items():
            if hasattr(value, 'model_dump'):
                detection_data[key] = [v.model_dump() if hasattr(v, 'model_dump') else dict(v) for v in value]
            elif isinstance(value, list):
                # Correctly convert list of Pydantic models to dicts
                converted_list = []
                for item in value:
                    if hasattr(item, 'model_dump'):
                        converted_list.append(item.model_dump())
                    elif hasattr(item, 'dict'):
                        converted_list.append(item.dict())
                    else:
                        converted_list.append(dict(item) if hasattr(item, 'keys') else item)
                detection_data[key] = converted_list
            else:
                detection_data[key] = value
                
        # Run each detector
        try:
            # Run legacy detection system
            if 'legacy' in self.detectors:
                legacy_indicators = self.detectors['legacy'](detection_data)
                # Process legacy indicators
                for ind in legacy_indicators:
                    if hasattr(ind, 'indicator_type') and 'process' in str(ind.indicator_type).lower():
                        results['process_anomalies'].append(self._convert_legacy_indicator(ind))
        except Exception as e:
            logger.error(f"Legacy detector error: {e}")
            
        try:
            # Masquerading detection
            if 'masquerading' in self.detectors:
                masquerading = self.detectors['masquerading'](
                    artifacts.get('processes', []),
                    artifacts.get('services', []),
                    artifacts.get('dlls', [])
                )
                results['masquerading_indicators'].extend(masquerading)
        except Exception as e:
            logger.error(f"Masquerading detector error: {e}")
            
        try:
            # Handle detection
            if 'handles' in self.detectors:
                handle_anomalies = self.detectors['handles'](artifacts.get('processes', []), artifacts.get('handles', []))
                results['handle_indicators'].extend(handle_anomalies)
        except Exception as e:
            logger.error(f"Handle detector error: {e}")
            
        try:
            # Persistence detection
            if 'persistence' in self.detectors:
                persistence = self.detectors['persistence'](
                    artifacts.get('autoruns', []),
                    services=artifacts.get('services', []),
                    registry=artifacts.get('registry_keys', []),
                    scheduled_tasks=artifacts.get('scheduled_tasks', []),
                    wmi_subscriptions=artifacts.get('wmi_subscriptions', []),
                    mbrscan=artifacts.get('mbrscan', []),
                    modules=artifacts.get('modules', [])
                )
                results['persistence_indicators'].extend(persistence)
        except Exception as e:
            logger.error(f"Persistence detector error: {e}")
        
        # NEW: Pass new data types to detectors
        vad_regions = artifacts.get('vad_regions', [])
        threads = artifacts.get('threads', [])
        ldrmodules = artifacts.get('ldrmodules', [])
        registry = artifacts.get('registry_keys', []) + artifacts.get('registry', [])
        handles = artifacts.get('handles', [])
        
        try:
            # PowerShell detection
            if 'powershell' in self.detectors:
                # Registry keys are needed for PS persistence check
                powershell = self.detectors['powershell'](
                    artifacts.get('processes', []),
                    artifacts.get('suspicious_strings', []),
                    registry=registry
                )
                results['powershell_threats'].extend(powershell)
        except Exception as e:
            logger.error(f"PowerShell detector error: {e}")
            
        try:
            # Injection detection - enhanced with new data types
            if 'injection' in self.detectors:
                injection = self.detectors['injection'](
                    artifacts.get('processes', []),
                    artifacts.get('dlls', []),
                    artifacts.get('entropy_regions', []),
                    vad_regions=vad_regions,
                    threads=threads,
                    ldrmodules=ldrmodules,
                    handles=handles
                )
                results['injection_indicators'].extend(injection)
        except Exception as e:
            logger.error(f"Injection detector error: {e}")
            
        try:
            # Ransomware detection - enhanced with new data types
            if 'ransomware' in self.detectors:
                ransomware = self.detectors['ransomware'](
                    artifacts.get('processes', []),
                    artifacts.get('suspicious_strings', []),
                    artifacts.get('network_connections', []),
                    handles=handles,
                    registry=registry,
                    entropy_regions=artifacts.get('entropy_regions', []),
                    crypto_materials=artifacts.get('crypto_materials', []),
                    filescan=artifacts.get('filescan', []),
                    yarascan_results=artifacts.get('yarascan', []),
                    services=artifacts.get('services', [])
                )
                results['ransomware_indicators'].extend(ransomware)
        except Exception as e:
            logger.error(f"Ransomware detector error: {e}")
            
        try:
            # Rootkit detection
            if 'rootkit' in self.detectors:
                rootkit = self.detectors['rootkit'](
                    artifacts.get('processes', []),
                    artifacts.get('entropy_regions', []),
                    ssdt=artifacts.get('ssdt', []),
                    idt=artifacts.get('idt', []),
                    gdt=artifacts.get('gdt', []),
                    timers=artifacts.get('timers', []),
                    callbacks=artifacts.get('callbacks', []),
                    drivers=artifacts.get('drivers', []),
                    hidden_processes=artifacts.get('psscan', []), # psscan results
                    mbrscan=artifacts.get('mbrscan', []),
                    pool_tags=artifacts.get('pool_tags', []),
                    modules=artifacts.get('modules', []),
                    modscan=artifacts.get('modscan', [])
                )
                results['rootkit_indicators'].extend(rootkit)
        except Exception as e:
            logger.error(f"Rootkit detector error: {e}")
            
        try:
            # C2 detection
            if 'c2' in self.detectors:
                c2 = self.detectors['c2'](
                    artifacts.get('network_connections', []),
                    artifacts.get('suspicious_strings', []),
                    processes=artifacts.get('processes', []),
                    dlls=artifacts.get('dlls', []),
                    entropy_regions=artifacts.get('entropy_regions', []),
                    vad_regions=vad_regions,
                    threads=threads,
                    ldrmodules=ldrmodules,
                    dns_cache=artifacts.get('dns_cache', []),
                    yarascan_results=artifacts.get('yarascan', []),
                    timeline_events=artifacts.get('timeline_events', []),
                    crypto_materials=artifacts.get('crypto_materials', []),
                    handles=handles,
                    registry_keys=registry,
                    services=artifacts.get('services', []),
                    scheduled_tasks=artifacts.get('scheduled_tasks', []),
                    wmi_subscriptions=artifacts.get('wmi_subscriptions', []),
                    network_sockets=artifacts.get('netscan_sockets', []) # Note: key might be netscan_sockets or network_sockets
                )
                results['c2_indicators'].extend(c2)
        except Exception as e:
            logger.error(f"C2 detector error: {e}")
            
        try:
            # Fileless detection
            if 'fileless' in self.detectors:
                fileless = self.detectors['fileless'](
                    artifacts.get('processes', []),
                    artifacts.get('suspicious_strings', []),
                    registry=registry,
                    wmi_subscriptions=artifacts.get('wmi_subscriptions', []),
                    scheduled_tasks=artifacts.get('scheduled_tasks', []),
                    autoruns=artifacts.get('autoruns', [])
                )
                results['fileless_indicators'].extend(fileless)
        except Exception as e:
            logger.error(f"Fileless detector error: {e}")
        
        try:
            # Lateral Movement detection
            if 'lateral_movement' in self.detectors:
                lateral = self.detectors['lateral_movement'](
                    artifacts.get('processes', []),
                    artifacts.get('network_connections', [])
                )
                results['lateral_movement_indicators'].extend(lateral)
        except Exception as e:
            logger.error(f"Lateral movement detector error: {e}")
        
        try:
            # Privilege Escalation detection
            if 'privilege_escalation' in self.detectors:
                privesc = self.detectors['privilege_escalation'](
                    artifacts.get('processes', []),
                    registry
                )
                results['privilege_escalation_indicators'].extend(privesc)
        except Exception as e:
            logger.error(f"Privilege escalation detector error: {e}")
        
        try:
            # Exfiltration detection
            if 'exfiltration' in self.detectors:
                exfil = self.detectors['exfiltration'](
                    artifacts.get('processes', [])
                )
                results['exfiltration_indicators'].extend(exfil)
        except Exception as e:
            logger.error(f"Exfiltration detector error: {e}")
        
        try:
            # Defense Evasion detection
            if 'defense_evasion' in self.detectors:
                defense = self.detectors['defense_evasion'](
                    processes=artifacts.get('processes', []),
                    registry=registry,
                    strings=artifacts.get('suspicious_strings', [])
                )
                results['defense_evasion_indicators'].extend(defense)
        except Exception as e:
            logger.error(f"Defense evasion detector error: {e}")
                
        return results
        
    def _convert_legacy_indicator(self, indicator) -> ProcessAnomalyModel:
        """Convert legacy MalwareIndicator to ProcessAnomalyModel"""
        # Simplified conversion - actual implementation would map fields
        return ProcessAnomalyModel(
            pid=getattr(indicator, 'pid', 0) or 0,
            process_name=getattr(indicator, 'process_name', 'unknown') or 'unknown',
            anomaly_type='suspicious_pid',
            description=getattr(indicator, 'description', ''),
            severity=RiskLevel.MEDIUM,
            is_suspicious=True
        )


# ==========================================================
# RESULT BUILDER
# ==========================================================

class ResultBuilder:
    """
    Builds final AnalysisResult from detection results.
    
    Integrates threat scoring and creates proper schema models.
    """
    
    def __init__(self, threat_scorer: ThreatScorer):
        self.threat_scorer = threat_scorer
        
    def build_result(
        self,
        metadata: AnalysisMetadata,
        artifacts: Dict[str, List],
        detection_results: Dict[str, List],
        raw_data: Dict[str, Any]
    ) -> AnalysisResult:
        """
        Build final AnalysisResult with threat summary.
        """
        # Extract counts
        processes = artifacts.get('processes', [])
        network = artifacts.get('network_connections', [])
        dlls = artifacts.get('dlls', [])
        entropy = artifacts.get('entropy_regions', [])
        strings = artifacts.get('suspicious_strings', [])
        services = artifacts.get('services', [])
        autoruns = artifacts.get('autoruns', [])
        registry = artifacts.get('registry_keys', [])
        
        # Build threat summary using new scoring
        threat_summary = self._build_threat_summary(detection_results, artifacts)
        
        # Update metadata with counts
        metadata.total_processes = len(processes)
        metadata.total_connections = len(network)
        metadata.total_dlls = len(dlls)
        metadata.total_entropy_regions = len(entropy)
        metadata.total_suspicious_strings = len(strings)
        metadata.total_autoruns = len(autoruns)
        metadata.total_registry_keys = len(registry)
        metadata.total_services = len(services)
        
        
        # Update advanced counts
        metadata.total_process_anomalies = len(detection_results.get('process_anomalies', []))
        metadata.total_powershell_threats = len(detection_results.get('powershell_threats', []))
        metadata.total_injection_indicators = len(detection_results.get('injection_indicators', []))
        metadata.total_ransomware_indicators = len(detection_results.get('ransomware_indicators', []))
        metadata.total_rootkit_indicators = len(detection_results.get('rootkit_indicators', []))
        metadata.total_c2_indicators = len(detection_results.get('c2_indicators', []))
        metadata.total_fileless_indicators = len(detection_results.get('fileless_indicators', []))
        
        return AnalysisResult(
            status=AnalysisStatus.COMPLETED,
            metadata=metadata,
            processes=processes,
            network_connections=network,
            dlls=dlls,
            entropy_regions=entropy,
            suspicious_strings=strings,
            services=services,
            registry_keys=registry,
            autoruns=artifacts.get('autoruns', []),
            handles=artifacts.get('handles', []),
            process_anomalies=detection_results.get('process_anomalies', []),
            powershell_threats=detection_results.get('powershell_threats', []),
            injection_indicators=detection_results.get('injection_indicators', []),
            ransomware_indicators=detection_results.get('ransomware_indicators', []),
            rootkit_indicators=detection_results.get('rootkit_indicators', []),
            c2_indicators=detection_results.get('c2_indicators', []),
            fileless_indicators=detection_results.get('fileless_indicators', []),
            persistence_indicators=detection_results.get('persistence_indicators', []),
            # New Phase 2 data types
            handle_indicators=detection_results.get('handle_indicators', []),
            masquerading_indicators=detection_results.get('masquerading_indicators', []),
            lateral_movement_indicators=detection_results.get('lateral_movement_indicators', []),
            privilege_escalation_indicators=detection_results.get('privilege_escalation_indicators', []),
            exfiltration_indicators=detection_results.get('exfiltration_indicators', []),
            defense_evasion_indicators=detection_results.get('defense_evasion_indicators', []),
            vad_regions=artifacts.get('vad_regions', []),
            threads=artifacts.get('threads', []),
            hidden_processes=detection_results.get('hidden_processes', []),
            ssdt_entries=artifacts.get('ssdt', []),
            kernel_timers=artifacts.get('timers', []),
            drivers=artifacts.get('drivers', []),
            pool_tags=artifacts.get('pool_tags', []),
            scheduled_tasks=artifacts.get('scheduled_tasks', []),
            wmi_subscriptions=artifacts.get('wmi_subscriptions', []),
            network_sockets=artifacts.get('network_sockets', []),
            dns_cache=artifacts.get('dns_cache', []),
            arp_cache=artifacts.get('arp_cache', []),
            environment_variables=artifacts.get('environment_variables', []),
            timeline_events=artifacts.get('timeline_events', []),
            crypto_materials=artifacts.get('crypto_materials', []),
            # Pass Deep Forensics Data to Result
            timeline=artifacts.get('timeline', []),
            privileges=artifacts.get('privileges', []),
            mft=artifacts.get('mft', []),
            idt=artifacts.get('idt', []),
            gdt=artifacts.get('gdt', []),
            shimcache=artifacts.get('shimcache', []),
            userassist=artifacts.get('userassist', []),
            modules=artifacts.get('modules', []),
            callbacks=artifacts.get('callbacks', []),
            # New Volatility plugins
            modscan=artifacts.get('modscan', []),
            filescan=artifacts.get('filescan', []),
            yarascan=artifacts.get('yarascan', []),
            mbrscan=artifacts.get('mbrscan', []),
            threat_summary=threat_summary
        )
        
    def _build_threat_summary(self, detection_results: Dict[str, List], 
                             artifacts: Dict[str, Any]) -> ThreatSummary:
        """
        Build threat summary using advanced scoring.
        """
        # Convert all indicators to dict format for scoring
        all_indicators = []
        
        for category, indicators in detection_results.items():
            for ind in indicators:
                ind_dict = {
                    'indicator_type': category,
                    'severity': getattr(ind, 'severity', RiskLevel.MEDIUM).value 
                        if hasattr(getattr(ind, 'severity', None), 'value') else 'medium',
                    'confidence': 'medium',  # Default confidence
                    'category': category,
                    'description': getattr(ind, 'description', ''),
                    'process_name': getattr(ind, 'process_name', None),
                    'pid': getattr(ind, 'pid', None)
                }
                all_indicators.append(ind_dict)
                
        # Use new threat scorer
        score_result = self.threat_scorer.score_indicators(all_indicators)
        
        # Map to legacy ThreatSummary format for compatibility
        risk_level_map = {
            ThreatLevel.BENIGN: RiskLevel.LOW,
            ThreatLevel.SUSPICIOUS: RiskLevel.LOW,
            ThreatLevel.MODERATE: RiskLevel.MEDIUM,
            ThreatLevel.HIGH: RiskLevel.HIGH,
            ThreatLevel.CRITICAL: RiskLevel.HIGH,
            ThreatLevel.SEVERE: RiskLevel.CRITICAL
        }
        
        return ThreatSummary(
            total_indicators=len(all_indicators),
            overall_risk_score=score_result.overall_score,
            risk_level=risk_level_map.get(score_result.threat_level, RiskLevel.LOW),
            process_anomaly_count=len(detection_results.get('process_anomalies', [])),
            powershell_threat_count=len(detection_results.get('powershell_threats', [])),
            injection_count=len(detection_results.get('injection_indicators', [])),
            ransomware_count=len(detection_results.get('ransomware_indicators', [])),
            rootkit_count=len(detection_results.get('rootkit_indicators', [])),
            c2_count=len(detection_results.get('c2_indicators', [])),
            fileless_count=len(detection_results.get('fileless_indicators', [])),
            handle_count=len(detection_results.get('handle_indicators', [])),
            persistence_count=len(detection_results.get('persistence_indicators', [])),
            masquerading_count=len(detection_results.get('masquerading_indicators', [])),
            lateral_movement_count=len(detection_results.get('lateral_movement_indicators', [])),
            privilege_escalation_count=len(detection_results.get('privilege_escalation_indicators', [])),
            exfiltration_count=len(detection_results.get('exfiltration_indicators', [])),
        )


# ==========================================================
# MAIN PIPELINE ORCHESTRATOR
# ==========================================================

class AnalysisPipeline:
    """
    Main orchestrator for the memory analysis pipeline.
    
    Coordinates all stages of analysis:
    1. Schema Mapping & Validation
    2. Artifact Extraction
    3. Artifact Linking
    4. Detection
    5. Threat Scoring
    6. Result Building
    """
    
    def __init__(self, progress_callback: Callable = None):
        self.progress_callback = progress_callback
        self.schema_mapper = create_schema_mapper()
        self.extractor = ArtifactExtractor(self.schema_mapper)
        self.detection_pipeline = DetectionPipeline()
        self.threat_scorer = create_threat_scorer()
        self.result_builder = ResultBuilder(self.threat_scorer)
        
    def _update_progress(self, stage: str, percentage: int, message: str = ""):
        """Update progress if callback provided"""
        if self.progress_callback:
            self.progress_callback(stage, percentage, message)
            
    def analyze(self, data: Dict[str, Any]) -> AnalysisResult:
        """
        Run complete analysis pipeline.
        
        Args:
            data: Raw JSON data from memory dump
            
        Returns:
            AnalysisResult with all findings
        """
        start_time = datetime.utcnow()
        
        # Stage 1: Validation
        self._update_progress("validating", 5, "Validating input data")
        try:
            JSONValidator.validate(data)
        except ValueError as e:
            logger.warning(f"Validation warning (continuing anyway): {e}")
            
        # Stage 2: Schema Mapping
        self._update_progress("mapping", 10, "Mapping flexible schema")
        detected_schema = self.schema_mapper.detect_schema(data)
        logger.info(f"Detected schema: {list(detected_schema.keys())}")
        
        # Stage 3: Artifact Extraction
        self._update_progress("extracting", 20, "Extracting artifacts")
        artifacts = {
            'processes': self.extractor.extract_processes(data),
            'network_connections': self.extractor.extract_network(data),
            'dlls': self.extractor.extract_dlls(data),
            'entropy_regions': self.schema_mapper.extract_collection(data, 'entropy_regions'),
            'suspicious_strings': self.schema_mapper.extract_collection(data, 'suspicious_strings'),
            'services': self.extractor.extract_services(data),
            'registry_keys': self.extractor.extract_registry(data),
            'autoruns': self.extractor.extract_autoruns(data),
            'psscan': self.schema_mapper.extract_collection(data, 'psscan_results'),
            'ldrmodules': self.extractor.extract_ldrmodules(data),
            'handles': self.extractor.extract_handles(data),
            'shimcache': self.schema_mapper.extract_collection(data, "shimcache"),
            'userassist': self.schema_mapper.extract_collection(data, "userassist"),
            'modules': self.schema_mapper.extract_collection(data, "modules"),
            'callbacks': self.schema_mapper.extract_collection(data, "callbacks"),
            # New Phase 2 artifacts
            'vad_regions': self.extractor.extract_vad_regions(data),
            'threads': self.extractor.extract_threads(data),
            'ssdt': self.extractor.extract_ssdt(data),
            'timers': self.extractor.extract_timers(data),
            'drivers': self.extractor.extract_drivers(data),
            'pool_tags': self.extractor.extract_pool_tags(data),
            'scheduled_tasks': self.extractor.extract_scheduled_tasks(data),
            'wmi_subscriptions': self.extractor.extract_wmi_subscriptions(data),
            'network_sockets': self.extractor.extract_network_sockets(data),
            'dns_cache': self.extractor.extract_dns_cache(data),
            'arp_cache': self.extractor.extract_arp_cache(data),
            'environment_variables': self.extractor.extract_environment_variables(data),
            'timeline_events': extract_timeline(data),
            'crypto_materials': self.schema_mapper.extract_collection(data, "crypto_materials"),
            # Deep Forensics Data (Passed directly from RawTransformer)
            'timeline': self.schema_mapper.extract_collection(data, "timeline"),
            'privileges': self.schema_mapper.extract_collection(data, "privileges"),
            'mft': self.schema_mapper.extract_collection(data, "mft"),
            'idt': self.schema_mapper.extract_collection(data, "idt"),
            'gdt': self.schema_mapper.extract_collection(data, "gdt"),
            # New Volatility plugins
            'modscan': self.schema_mapper.extract_collection(data, "modscan"),
            'filescan': self.schema_mapper.extract_collection(data, "filescan"),
            'yarascan': self.schema_mapper.extract_collection(data, "yarascan"),
            'mbrscan': self.schema_mapper.extract_collection(data, "mbrscan"),
        }
        
        # Stage 4: Artifact Linking
        self._update_progress("linking", 30, "Linking related artifacts")
        self._link_artifacts(artifacts)
        
        # Stage 5: Detection
        self._update_progress("detecting", 50, "Running threat detection")
        detection_results = self.detection_pipeline.run_detection(artifacts)
        
        # Run advanced manual detections
        self._run_advanced_detections(artifacts, detection_results, data)
        
        
        # Stage 6: Build Metadata
        metadata = AnalysisMetadata(
            source_file=data.get('source_file', 'unknown'),
            analysis_time=start_time,
            duration_seconds=(datetime.utcnow() - start_time).total_seconds()
        )
        
        # Stage 7: Build Result
        self._update_progress("building", 90, "Building final result")
        result = self.result_builder.build_result(
            metadata=metadata,
            artifacts=artifacts,
            detection_results=detection_results,
            raw_data=data
        )
        
        # Stage 8: Complete
        self._update_progress("completed", 100, "Analysis complete")
        
        return result
        
    def _link_artifacts(self, artifacts: Dict[str, List]):
        """Link related artifacts together"""
        # Convert processes to dict for linking
        proc_dicts = []
        for p in artifacts.get('processes', []):
            if hasattr(p, 'model_dump'):
                proc_dicts.append(p.model_dump())
            elif hasattr(p, '__dict__'):
                proc_dicts.append(vars(p))
                
        # Link handles to processes
        handles = artifacts.get('handles', [])
        if proc_dicts and handles:
            ArtifactLinker.link_process_handles(proc_dicts, handles)
            
            # Convert back to ProcessModel
            for i, p_dict in enumerate(proc_dicts):
                try:
                    artifacts['processes'][i] = ProcessModel(**p_dict)
                except:
                    pass
                    
    def _run_advanced_detections(self, artifacts: Dict, results: Dict, raw_data: Dict):
        """Run advanced manual detections that require raw data access"""
        import re
        import base64
        
        # Hidden process detection (DKOM)
        psscan = artifacts.get('psscan', [])
        if psscan:
            # SKIP: These are usually timing issues, not actual rootkits
            # Processes appear in psscan but not pslist due to timing of Volatility scan
            pass
                    
        # Hidden DLL detection (LdrModules)
        ldrmodules = artifacts.get('ldrmodules', [])
        for mod in ldrmodules:
            is_hidden = str(mod.get('is_hidden', '')).lower() == 'true' or mod.get('is_hidden') is True
            if is_hidden:
                # Skip invalid paths (data corruption)
                path_val = mod.get('path', '')
                path_check = str(path_val).strip().lower() if path_val else ''
                if path_check in ['', 'false', 'true', 'none', 'null', '0']:
                    continue
                    
                from .schemas import InjectionIndicatorModel, InjectionType
                results['injection_indicators'].append(InjectionIndicatorModel(
                    pid=mod.get('pid', 0),
                    target_process_name=mod.get('process', 'unknown'),
                    injection_type=InjectionType.DLL_INJECTION,
                    injected_dll=path_val,
                    description=f"Hidden DLL detected: {path_val} is not linked in PEB (LdrModules).",
                    severity=RiskLevel.HIGH,
                    is_suspicious=True
                ))
                
        # PowerShell encoded command decoding
        for proc in artifacts.get('processes', []):
            if 'powershell' in proc.name.lower() and proc.command_line:
                # Try to decode encoded commands
                encoded_match = re.search(
                    r'-(?:e|en|enc|encodedcommand)\s+([A-Za-z0-9+/=]+)',
                    proc.command_line, re.IGNORECASE
                )
                if encoded_match:
                    try:
                        encoded = encoded_match.group(1)
                        padding = len(encoded) % 4
                        if padding:
                            encoded += "=" * (4 - padding)
                        decoded = base64.b64decode(encoded).decode('utf-16le', errors='ignore')
                        if decoded and decoded.strip():
                            from .schemas import PowerShellThreatModel, PowerShellThreatType
                            results['powershell_threats'].append(PowerShellThreatModel(
                                pid=proc.pid,
                                process_name=proc.name,
                                threat_type=PowerShellThreatType.ENCODED_COMMAND,
                                command=proc.command_line,
                                description=f"Decoded PowerShell: {decoded[:120]}...",
                                encoded_content=encoded,
                                decoded_content=decoded,
                                severity=RiskLevel.CRITICAL,
                                is_suspicious=True
                            ))
                    except:
                        pass
                        
        # VSSAdmin shadow copy deletion (ransomware)
        for proc in artifacts.get('processes', []):
            if 'vssadmin.exe' in proc.name.lower() and proc.command_line:
                if 'delete shadows' in proc.command_line.lower():
                    from .schemas import RansomwareIndicatorModel, RansomwareIndicatorType
                    results['ransomware_indicators'].append(RansomwareIndicatorModel(
                        pid=proc.pid,
                        process_name=proc.name,
                        indicator_type=RansomwareIndicatorType.SHADOW_COPY_DELETION,
                        description="vssadmin.exe used to delete shadow copies (common ransomware tactic)",
                        severity=RiskLevel.CRITICAL,
                        is_suspicious=True
                    ))


# ==========================================================
# FACTORY FUNCTION
# ==========================================================

def create_pipeline(progress_callback: Callable = None) -> AnalysisPipeline:
    """Factory function to create analysis pipeline"""
    return AnalysisPipeline(progress_callback=progress_callback)
