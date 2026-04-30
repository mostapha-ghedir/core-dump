# backend/forensics_engine/analyzer/analyzer.py
# Advanced Memory Analyzer with comprehensive threat detection
#
# This module maintains backward compatibility with existing FastAPI routes.
# The actual analysis is delegated to the new pipeline.py for improved architecture.
#
from typing import Dict, Callable, List
from datetime import datetime
import re
import base64
import traceback
from backend.forensics_engine.analyzer.schemas import (
    AnalysisResult, AnalysisMetadata, ThreatSummary, AnalysisStatus,
    ProcessModel, NetworkConnectionModel, DLLModel, EntropyRegionModel,
    SuspiciousStringModel, AnalysisProgress,
    # New models
    ServiceModel, RegistryKeyModel, HandleModel, MasqueradingIndicatorModel,
    ProcessAnomalyModel, PowerShellThreatModel, PowerShellThreatType, InjectionIndicatorModel, InjectionType, HandleIndicatorModel,
    RansomwareIndicatorModel, RansomwareIndicatorType, RootkitIndicatorModel, RootkitIndicatorType, C2IndicatorModel,
    FilelessIndicatorModel, RiskLevel, ProcessAnomalyType,
    # Phase 2 models (used for extraction, not directly for detection in legacy mode)
    VADRegionModel, ThreadInfoModel, HiddenProcessModel,
    TimelineEventModel, CryptoMaterialModel
)
from .validator import JSONValidator
from .normalizers.generic import GenericNormalizer

# Try to import new pipeline, fall back to legacy if not available
try:
    from .pipeline import create_pipeline, AnalysisPipeline
    HAS_NEW_PIPELINE = True
except ImportError:
    HAS_NEW_PIPELINE = False

# Import extractors for legacy mode
from .extractors.process_extractor import ProcessExtractor
from .extractors.network_extractor import NetworkExtractor
from .extractors.dll_extractor import DLLExtractor
from .extractors.entropy_extractor import EntropyExtractor
from .extractors.string_extractor import StringExtractor

# Import modular detectors
from backend.forensics_engine.detectors.masquerading_detector import detect_masquerading
from backend.forensics_engine.detectors.handle_detector import detect_handle_anomalies
from backend.forensics_engine.detectors.persistence_detector import detect_persistence
from backend.forensics_engine.detectors.powershell_detector import detect_powershell_threats
from backend.forensics_engine.detectors.injection_detector import detect_code_injection
from backend.forensics_engine.detectors.ransomware_detector import detect_ransomware
from backend.forensics_engine.detectors.rootkit_detector import detect_rootkits
from backend.forensics_engine.detectors.c2_detector import detect_c2
from backend.forensics_engine.detectors.fileless_detector import detect_fileless_threats
from backend.forensics_engine.detectors.defense_evasion_detector import detect_defense_evasion
from backend.forensics_engine.detectors.defense_evasion_detector import detect_defense_evasion
from backend.forensics_engine.detectors.lateral_movement_detector import detect_lateral_movement
from backend.forensics_engine.detectors.privilege_escalation_detector import detect_privilege_escalation
from backend.forensics_engine.detectors.exfiltration_detector import detect_exfiltration

# Import advanced detector
from backend.forensics_engine.detectors.Detector import (
    run_system_detection, MalwareIndicator,
    IndicatorType, IndicatorSeverity
)

# Import the new Automated Investigator
from backend.forensics_engine.detectors.advanced_rules import AutomatedInvestigator


class MemoryAnalyzer:
    def __init__(self, progress_callback: Callable[[AnalysisProgress], None] = None):
        """
        :param progress_callback: Callable[[AnalysisProgress], None]
        """
        self.normalizer = GenericNormalizer()
        self.progress_callback = progress_callback
        
        # Use new pipeline if available
        self.use_pipeline = HAS_NEW_PIPELINE
        if self.use_pipeline:
            self.pipeline = create_pipeline(progress_callback=self._create_pipeline_callback())
    
    def _create_pipeline_callback(self):
        """Create callback for pipeline progress updates"""
        if not self.progress_callback:
            return None
            
        def pipeline_callback(stage: str, percentage: int, message: str = ""):
            progress = AnalysisProgress(
                stage=stage,
                percentage=percentage,
                message=message,
                started_at=datetime.utcnow(),
                updated_at=datetime.utcnow()
            )
            self.progress_callback(progress)
            
        return pipeline_callback

    def _update_progress(self, stage: str, percentage: int, message: str = ""):
        if self.progress_callback:
            progress = AnalysisProgress(
                stage=stage,
                percentage=percentage,
                message=message,
                started_at=datetime.utcnow(),
                updated_at=datetime.utcnow()
            )
            self.progress_callback(progress)

    def analyze(self, data: Dict) -> AnalysisResult:
        """
        Main analysis method.
        
        Uses new pipeline if available, falls back to legacy mode.
        """
        # Use new pipeline for improved architecture
        if self.use_pipeline:
            try:
                return self._analyze_with_pipeline(data)
            except Exception as e:
                # Fall back to legacy if pipeline fails
                print(f"Pipeline failed, falling back to legacy: {e}")
                return self._analyze_legacy(data)
        else:
            return self._analyze_legacy(data)
            
    def _analyze_with_pipeline(self, data: Dict) -> AnalysisResult:
        """Analyze using the new pipeline architecture"""
        return self.pipeline.analyze(data)
        
    def _analyze_legacy(self, data: Dict) -> AnalysisResult:
        """
        Legacy analysis method for backward compatibility.
        This contains the original analysis logic.
        """
        start_time = datetime.utcnow()

        # 1️⃣ Validate JSON
        self._update_progress("validating", 5, "Validating JSON structure")
        JSONValidator.validate(data)

        # 2️⃣ Normalize
        self._update_progress("normalizing", 10, "Normalizing JSON structure")
        normalized = self.normalizer.normalize(data)

        # 3️⃣ Extract Processes
        self._update_progress("extracting_processes", 15, "Extracting processes")
        processes: list[ProcessModel] = ProcessExtractor.extract(normalized)

        # 🛡️ Fallback: If extractor found nothing, try common alternative keys (User Flexibility)
        if not processes:
            for key in ["processes", "process_list", "procs", "pslist", "ProcList"]:
                if key in normalized and isinstance(normalized[key], list) and normalized[key]:
                    try:
                        processes = [ProcessModel(**p) for p in normalized[key]]
                        break
                    except Exception:
                        continue

        # 4️⃣ Extract Network Connections
        self._update_progress("extracting_network", 20, "Extracting network connections")
        network: list[NetworkConnectionModel] = NetworkExtractor.extract(normalized)

        # 5️⃣ Extract DLLs
        self._update_progress("extracting_dlls", 25, "Extracting loaded DLLs")
        dlls: list[DLLModel] = DLLExtractor.extract(normalized)

        # 6️⃣ Extract Entropy Regions
        self._update_progress("extracting_entropy", 30, "Extracting high-entropy regions")
        entropy: list[EntropyRegionModel] = EntropyExtractor.extract(normalized)

        # 7️⃣ Extract Suspicious Strings
        self._update_progress("extracting_strings", 35, "Extracting suspicious strings")
        strings: list[SuspiciousStringModel] = StringExtractor.extract(normalized)

        # 🛡️ Fallback: If strings missing in normalized, try raw data
        # (Sometimes normalizers strip unknown fields)
        if not strings and "suspicious_strings" in data:
            strings = StringExtractor.extract(data)

        # 7️⃣.5️⃣ Extract Deep Artifacts (Services & Registry)
        # بما أننا لم ننشئ Extractor خاص لها بعد، نستخرجها مباشرة من البيانات المطبعة
        # FIX: Check raw 'data' if 'normalized' is missing services
        raw_services = normalized.get("services", []) or data.get("services", [])
        if not raw_services: # Fallback for services
            raw_services = normalized.get("svcscan", []) or normalized.get("service_list", []) or \
                           data.get("svcscan", []) or data.get("service_list", [])
            
        # Robust extraction: process items individually so one bad item doesn't kill the whole list
        services: list[ServiceModel] = []
        if raw_services:
            for s in raw_services:
                try:
                    services.append(ServiceModel(**s))
                except Exception:
                    continue
        
        # This is now the primary source for persistence detection
        autoruns = normalized.get("autoruns", []) or data.get("autoruns", [])
        raw_registry = normalized.get("registry_keys", []) or normalized.get("registry", []) or data.get("registry_keys", []) or data.get("registry", [])
        registry_keys: list[RegistryKeyModel] = []
        if raw_registry:
            for r in raw_registry:
                try:
                    registry_keys.append(RegistryKeyModel(**r))
                except Exception:
                    continue
        
        # 🔗 DATA LINKING: Connect detached artifacts (Handles) to Processes
        # FIX: Check raw data and consolidate handles from processes if needed
        raw_handles = normalized.get("handles", []) or data.get("handles", [])
        
        # Fallback: If raw_handles is still empty, try to harvest from processes list
        if not raw_handles and processes:
            for p in processes:
                if hasattr(p, 'handles') and p.handles:
                    for h in p.handles:
                        # Convert HandleModel to dict if needed
                        h_dict = h.model_dump() if hasattr(h, 'model_dump') else dict(h)
                        h_dict['pid'] = p.pid # Ensure PID is attached
                        h_dict['process_name'] = p.name
                        raw_handles.append(h_dict)
        
        if raw_handles and processes:
            # Create a map for fast lookup O(1)
            proc_map = {p.pid: p for p in processes}
            for h in raw_handles:
                pid = h.get("pid")
                if pid in proc_map:
                    try:
                        # Map loose dict to HandleModel and attach to process
                        handle_obj = HandleModel(**h)
                        proc_map[pid].handles.append(handle_obj)
                    except Exception:
                        pass # Skip invalid handles

        # 8️⃣ Run Detection Engines
        self._update_progress("detecting", 45, "Running advanced threat detection")
        
        # 🛡️ PRE-DETECTION: Extract Advanced Artifacts (Move Up)
        # We extract these BEFORE detectors run so they can use this data.
        # We check 'data' (raw) as fallback if 'normalized' misses them.
        
        def _get_artifact(key, default=[]):
            val = normalized.get(key)
            if not val and key in data:
                val = data[key] or []
            return val or default

        vad_regions = _get_artifact('vad_regions')
        threads = _get_artifact('threads')
        ssdt = _get_artifact('ssdt_entries') or _get_artifact('ssdt')
        idt = _get_artifact('idt')
        gdt = _get_artifact('gdt')
        timers = _get_artifact('kernel_timers') or _get_artifact('timers')
        callbacks = _get_artifact('callbacks')
        drivers = _get_artifact('drivers')
        mbrscan = _get_artifact('mbrscan')
        # Ensure scheduled_tasks is a list
        scheduled_tasks = _get_artifact('scheduled_tasks')
        wmi_subscriptions = _get_artifact('wmi_subscriptions')
        hidden_procs_raw = _get_artifact('hidden_processes')
        psscan_raw = _get_artifact('psscan_results')
        pool_tags = _get_artifact('pool_tags')
        modules_raw = _get_artifact('modules')
        modscan_raw = _get_artifact('modscan')
        ldrmodules_data = _get_artifact('ldrmodules')
        filescan = _get_artifact('filescan')
        psscan_raw = _get_artifact('psscan_results')
        yarascan_results = _get_artifact('yarascan')
        strings_raw = _get_artifact('suspicious_strings')
        dns_cache = _get_artifact('dns_cache')
        timeline_events = _get_artifact('timeline_events')
        crypto_materials_raw = _get_artifact('crypto_materials')
        crypto_materials = self._extract_crypto(data)
        
        # Prepare data for advanced detection
        detection_data = {
            "processes": processes,
            "network_connections": network,
            "dlls": dlls,
            "entropy_regions": entropy,
            "suspicious_strings": strings,
            "services": services,
            "autoruns": autoruns # Pass autoruns to detector
        }
        
        # Convert Pydantic models to dicts for detector compatibility
        detection_data = {
            "processes": [p.model_dump() if hasattr(p, 'model_dump') else dict(p) for p in detection_data["processes"]],
            "network_connections": [n.model_dump() if hasattr(n, 'model_dump') else dict(n) for n in detection_data["network_connections"]] if detection_data["network_connections"] else [],
            "dlls": [d.model_dump() if hasattr(d, 'model_dump') else dict(d) for d in detection_data["dlls"]],
            "entropy_regions": [e.model_dump() if hasattr(e, 'model_dump') else dict(e) for e in detection_data["entropy_regions"]],
            "suspicious_strings": [s.model_dump() if hasattr(s, 'model_dump') else dict(s) for s in detection_data["suspicious_strings"]],
            "services": [s.model_dump() if hasattr(s, 'model_dump') else dict(s) for s in detection_data["services"]],
            "autoruns": detection_data["autoruns"] # Already a list of dicts
        }
        
        # Run advanced detection engine
        indicators: list[MalwareIndicator] = run_system_detection(detection_data)

        # 9️⃣ Consolidate results from all detectors
        self._update_progress("processing_indicators", 60, "Processing advanced indicators")
        
        # A) Run new, modular, high-precision detectors
        masquerading_indicators = detect_masquerading(processes, services, dlls)
        handle_indicators = detect_handle_anomalies(processes, raw_handles)
        persistence_indicators = detect_persistence(autoruns)
        powershell_threats = detect_powershell_threats(processes, strings, registry_keys)
        defense_evasion_indicators = detect_defense_evasion(
            processes=processes, 
            registry=registry_keys, 
            strings=strings
        )
        lateral_movement_indicators = detect_lateral_movement(processes, network)
        privilege_escalation_indicators = detect_privilege_escalation(processes, registry_keys)
        exfiltration_indicators = detect_exfiltration(processes)
        
        # Get new artifact data
        vad_regions = normalized.get('vad_regions', [])
        threads = normalized.get('threads', [])
        ldrmodules_data = normalized.get('ldrmodules', [])
        registry_data = normalized.get('registry_keys', []) + normalized.get('registry', [])
        
        # Additional artifacts for deep analysis
        ssdt = normalized.get('ssdt_entries', []) or normalized.get('ssdt', [])
        idt = normalized.get('idt', [])
        gdt = normalized.get('gdt', [])
        timers = normalized.get('kernel_timers', []) or normalized.get('timers', [])
        callbacks = normalized.get('callbacks', [])
        drivers = normalized.get('drivers', [])
        mbrscan = normalized.get('mbrscan', [])
        scheduled_tasks = normalized.get('scheduled_tasks', [])
        wmi_subscriptions = normalized.get('wmi_subscriptions', [])
        hidden_procs = normalized.get('hidden_processes', [])
        
        injection_indicators = detect_code_injection(processes, dlls, entropy, vad_regions, threads, ldrmodules_data, raw_handles)
        
        # Enhanced Ransomware Detection
        ransomware_indicators = detect_ransomware(
            processes=processes,
            strings=strings,
            network=network,
            handles=raw_handles,
            registry=registry_keys,
            entropy_regions=entropy,
            crypto_materials=crypto_materials,
            filescan=filescan,
            yarascan_results=yarascan_results,
            services=services,
        )
        
        # Enhanced Rootkit Detection
        rootkit_indicators = detect_rootkits(
            processes, entropy, ssdt, idt, gdt, timers, callbacks, drivers, hidden_procs, mbrscan,
            pool_tags=normalized.get('pool_tags', []),
            modules=modules_raw,
            modscan=modscan_raw,
            irp_hooks=normalized.get('irp_hooks', []) or data.get('irp_hooks', []),
            psscan_data=psscan_raw,
            strings_data=strings_raw,
            handles=raw_handles,
            services=services,
            yarascan_results=yarascan_results
        )
        
        # Enhanced Persistence Detection
        persistence_extended = detect_persistence(
            autoruns=autoruns,
            services=services,
            registry=registry_keys,
            scheduled_tasks=scheduled_tasks,
            wmi_subscriptions=wmi_subscriptions,
            mbrscan=mbrscan,
            modules=modules_raw,
            processes=processes
        )
        
        # Enhanced C2 Detection
        c2_indicators = detect_c2(
            network=network,
            strings=strings,
            processes=processes,
            dlls=dlls,
            entropy_regions=entropy,
            vad_regions=vad_regions,
            threads=threads,
            ldrmodules=ldrmodules_data,
            dns_cache=dns_cache,
            yarascan_results=yarascan_results,
            timeline_events=timeline_events,
            crypto_materials=crypto_materials_raw,
            handles=raw_handles,
            registry_keys=registry_keys, services=services, scheduled_tasks=scheduled_tasks, wmi_subscriptions=wmi_subscriptions, network_sockets=normalized.get('network_sockets', []))
        
        fileless_threats = detect_fileless_threats(
            processes=processes,
            strings=strings,
            registry=registry_keys,
            wmi_subscriptions=wmi_subscriptions,
            scheduled_tasks=scheduled_tasks,
            autoruns=autoruns
        )
        
        # D) Run Automated Investigator (The 60+ Rules Engine)
        self._update_progress("advanced_investigation", 70, "Running automated digital investigation...")
        investigator = AutomatedInvestigator(data) # 'data' contains raw plugin outputs
        adv_findings = investigator.run()
        
        # Merge findings
        injection_indicators.extend(adv_findings["injections"])
        rootkit_indicators.extend(adv_findings["rootkits"])
        c2_indicators.extend(adv_findings["c2"])
        # You can also map 'anomalies' to process_anomalies if needed

        # B) Extract results from the legacy detector (for remaining categories)
        process_anomalies = self._extract_process_anomalies(indicators) # e.g., parent process spoofing
        # injection_indicators are now handled by the new modular detector
        # rootkit_indicators are now handled by the new modular detector
        # c2_indicators are now handled by the new modular detector
        fileless_indicators = [] # This list will be populated by our modular detectors

        # 🛡️ C) ENHANCEMENT: Manual detection for missing Advanced Threats
        # -----------------------------------------------------------------
        
        # 1. Rootkit Detection (DKOM - Process Hiding)
        # Compare pslist (processes) vs psscan (raw data)
        psscan_data = data.get("psscan_results", []) or normalized.get("psscan_results", [])
        if psscan_data:
            # SKIP: These are usually timing issues, not actual rootkits
            # Processes appear in psscan but not pslist due to timing of Volatility scan
            pass

        # 2. Code Injection (Hidden DLLs)
        # Check ldrmodules for unlinked DLLs
        ldrmodules_data = data.get("ldrmodules", []) or normalized.get("ldrmodules", [])
        for mod in ldrmodules_data:
            # Check boolean (handle string "True"/"False" or bool type)
            is_hidden = str(mod.get("is_hidden", "")).lower() == "true" or mod.get("is_hidden") is True
            if is_hidden:
                # Skip invalid paths (data corruption)
                path_val = mod.get("path", "")
                path_check = str(path_val).strip().lower() if path_val else ""
                if path_check in ["", "false", "true", "none", "null", "0"]:
                    continue
                    
                injection_indicators.append(InjectionIndicatorModel(
                    pid=mod.get("pid", 0),
                    target_process_name=mod.get("process", "unknown"),
                    injection_type=InjectionType.DLL_INJECTION,
                    injected_dll=path_val,
                    description=f"Hidden DLL detected: {path_val} is not linked in PEB (LdrModules).",
                    severity=RiskLevel.HIGH,
                    is_suspicious=True
                ))
        
        # 3. PowerShell Threats (Manual Detection Block)
        # This block will run for all powershell processes and check for various threat patterns.
        all_ps_procs = [p for p in processes if "powershell" in p.name.lower() and p.command_line]

        for ps_proc in all_ps_procs:
            # Avoid duplicates if modular detector already found it
            if any(t.pid == ps_proc.pid for t in powershell_threats):
                continue

            # Pattern 1: Encoded Commands (-e, -en, -enc, -encodedcommand)
            encoded_match = re.search(r'-(?:e|en|enc|encodedcommand)\s+([^\s]+)', ps_proc.command_line, re.IGNORECASE)
            if not encoded_match: # If first regex fails, try a greedier one for payloads with spaces
                encoded_match = re.search(r'-(?:e|en|enc|encodedcommand)\s+(.*)$', ps_proc.command_line, re.IGNORECASE)

            if encoded_match:
                try:
                    encoded_command_raw = encoded_match.group(1).strip("'\"")
                    encoded_command_cleaned = "".join(encoded_command_raw.split())

                    # Fix Base64 padding
                    padding = len(encoded_command_cleaned) % 4
                    if padding:
                        encoded_command_cleaned += "=" * (4 - padding)

                    decoded_command = base64.b64decode(encoded_command_cleaned).decode('utf-16le', errors='ignore')
                    
                    # Check if decoding was successful and produced meaningful content
                    if decoded_command and decoded_command.strip():
                        powershell_threats.append(
                            PowerShellThreatModel(
                                pid=ps_proc.pid,
                                process_name=ps_proc.name,
                                threat_type=PowerShellThreatType.ENCODED_COMMAND,
                                command=ps_proc.command_line,
                                description=f"Decoded PowerShell command: {decoded_command[:120]}...",
                                encoded_content=encoded_command_cleaned,
                                decoded_content=decoded_command,
                                severity=RiskLevel.CRITICAL,
                                is_suspicious=True
                            )
                        )
                        continue # Move to the next process

                except Exception as e:
                    print(f"⚠️ DEBUG: Failed to decode PowerShell for PID {ps_proc.pid}. Error: {e}")
                    traceback.print_exc() # Force print the full error

            # Pattern 2: Clear-text malicious commands (if not encoded)
            cmd_lower = ps_proc.command_line.lower()
            if any(kw in cmd_lower for kw in ["downloadstring", "invoke-expression", "iex"]):
                powershell_threats.append(
                    PowerShellThreatModel(
                        pid=ps_proc.pid,
                        process_name=ps_proc.name,
                        threat_type=PowerShellThreatType.DOWNLOAD_CRADLE, # Or invoke_expression
                        command=ps_proc.command_line,
                        description=f"Suspicious clear-text PowerShell command detected.",
                        severity=RiskLevel.HIGH,
                        is_suspicious=True
                    )
                )
                continue

        # 4. Ransomware Indicators (Shadow Copy Deletion)
        vssadmin_proc = next((p for p in processes if "vssadmin.exe" in p.name.lower() and p.command_line and "delete shadows" in p.command_line.lower()), None)
        if vssadmin_proc and not ransomware_indicators:
            ransomware_indicators.append(
                RansomwareIndicatorModel(
                    pid=vssadmin_proc.pid,
                    process_name=vssadmin_proc.name,
                    indicator_type=RansomwareIndicatorType.SHADOW_COPY_DELETION,
                    description="A process used vssadmin.exe to delete volume shadow copies, a common ransomware tactic to prevent recovery.",
                    severity=RiskLevel.CRITICAL,
                    is_suspicious=True
                )
            )

        # -----------------------------------------------------------------

        # C) Add modular detector results to the main lists
        fileless_indicators.extend(fileless_threats)

        # 🔟 Build Threat Summary
        self._update_progress("calculating_threat_summary", 80, "Calculating threat summary")
        all_threats = {
            "process_anomalies": process_anomalies,
            "powershell_threats": powershell_threats,
            "injection_indicators": injection_indicators,
            "ransomware_indicators": ransomware_indicators,
            "rootkit_indicators": rootkit_indicators,
            "c2_indicators": c2_indicators,
            "fileless_indicators": fileless_indicators,
            "handle_indicators": handle_indicators,
            "persistence_indicators": persistence_extended, # Use the enhanced list directly
            "masquerading_indicators": masquerading_indicators,
            "defense_evasion_indicators": defense_evasion_indicators,
            "lateral_movement_indicators": lateral_movement_indicators,
            "privilege_escalation_indicators": privilege_escalation_indicators,
            "exfiltration_indicators": exfiltration_indicators,
        }
        threat_summary = self._build_threat_summary(all_threats)

        # 1️⃣1️⃣ Build metadata
        self._update_progress("building_metadata", 90, "Building analysis metadata")
        metadata = AnalysisMetadata(
            source_file=normalized.get("source_file", "unknown"),
            analysis_time=start_time,
            duration_seconds=(datetime.utcnow() - start_time).total_seconds(),
            total_processes=len(processes),
            total_connections=len(network),
            total_dlls=len(dlls),
            total_entropy_regions=len(entropy),
            total_suspicious_strings=len(strings),
            total_autoruns=len(autoruns),
            total_services=len(services),
            total_registry_keys=len(registry_keys),
            # Advanced counts
            total_process_anomalies=len(process_anomalies),
            total_powershell_threats=len(powershell_threats),
            total_injection_indicators=len(injection_indicators),
            total_ransomware_indicators=len(ransomware_indicators),
            total_rootkit_indicators=len(rootkit_indicators),
            total_c2_indicators=len(c2_indicators),
            total_fileless_indicators=len(fileless_indicators),
            total_handle_indicators=len(handle_indicators),
            total_persistence_indicators=len(persistence_extended),
            total_masquerading_indicators=len(masquerading_indicators),
            # total_defense_evasion_indicators=len(defense_evasion_indicators), # Add to metadata schema if needed
            total_lateral_movement_indicators=len(lateral_movement_indicators),
            total_privilege_escalation_indicators=len(privilege_escalation_indicators),
            total_exfiltration_indicators=len(exfiltration_indicators),
        )

        # 1️⃣2️⃣ Complete
        self._update_progress("completed", 100, "Analysis completed")
        
        # Extract new data types from input data
        vad_regions = self._extract_vad_regions(data)
        threads = self._extract_threads(data)
        hidden_processes = self._extract_hidden_processes(data)
        timeline_events = self._extract_timeline(data)
        env_vars = self._extract_env_vars(data)
        
        return AnalysisResult(
            status=AnalysisStatus.COMPLETED,
            metadata=metadata,
            processes=processes,
            network_connections=network,
            dlls=dlls,
            entropy_regions=entropy,
            suspicious_strings=strings,
            # Deep artifacts
            services=services,
            registry_keys=registry_keys,
            autoruns=autoruns,
            handles=[h.model_dump() if hasattr(h, 'model_dump') else dict(h) for h in raw_handles] if raw_handles else [],
            # Advanced indicators
            process_anomalies=process_anomalies,
            powershell_threats=powershell_threats,
            injection_indicators=injection_indicators,
            ransomware_indicators=ransomware_indicators,
            rootkit_indicators=rootkit_indicators,
            c2_indicators=c2_indicators,
            fileless_indicators=fileless_indicators,
            handle_indicators=handle_indicators,
            masquerading_indicators=masquerading_indicators,
            persistence_indicators=persistence_extended,
            defense_evasion_indicators=defense_evasion_indicators,
            lateral_movement_indicators=lateral_movement_indicators,
            privilege_escalation_indicators=privilege_escalation_indicators,
            exfiltration_indicators=exfiltration_indicators,
            # New Phase 2 fields
            vad_regions=vad_regions,
            threads=threads,
            hidden_processes=hidden_processes,
            timeline_events=timeline_events,
            environment_variables=env_vars,
            crypto_materials=crypto_materials,
            threat_summary=threat_summary
        )

    def _extract_process_anomalies(self, indicators: List[MalwareIndicator]) -> List[ProcessAnomalyModel]:
        """Extract process anomaly indicators into models"""
        models = []
        valid_anomaly_types = {item.value for item in ProcessAnomalyType}
        for ind in indicators:
            if ind.indicator_type in [IndicatorType.PROCESS_ANOMALY, IndicatorType.HIDDEN_PROCESS]:
                anomaly_type = (ind.details.get("anomaly_type") or "suspicious_pid").lower() if ind.details else "suspicious_pid"
                if anomaly_type not in valid_anomaly_types:
                    anomaly_type = "suspicious_pid"
                models.append(ProcessAnomalyModel(
                    pid=ind.pid or 0,
                    process_name=ind.process_name or "unknown",
                    anomaly_type=anomaly_type,
                    description=ind.description,
                    parent_pid=ind.details.get("ppid") if ind.details else None,
                    parent_name=ind.details.get("parent_name") if ind.details else None,
                    path=ind.details.get("path") if ind.details else None,
                    severity=self._convert_severity(ind.severity),
                    is_suspicious=True,
                    flags=[ind.indicator_type.value]
                ))
        return models

    def _extract_fileless_indicators(self, indicators: List[MalwareIndicator]) -> List[FilelessIndicatorModel]:
        """Extract fileless attack indicators into models"""
        return [ind.to_dict() for ind in indicators]
    
    def _extract_vad_regions(self, data: Dict) -> List[Dict]:
        """Extract VAD regions from input data"""
        from backend.forensics_engine.analyzer.schemas import VADRegionModel
        regions = []
        vad_list = data.get('vad_regions', [])
        for v in vad_list:
            try:
                model = VADRegionModel(
                    pid=v.get('pid', 0),
                    process_name=v.get('process_name'),
                    start=v.get('start_address', v.get('start', '0')),
                    end=v.get('end_address', v.get('end', '0')),
                    tag=v.get('tag', ''),
                    protection=v.get('protection', ''),
                    commit_charge=v.get('commit_charge'),
                    private_memory=v.get('private_memory', False),
                    mapped_file=v.get('mapped_file'),
                    entropy=v.get('entropy'),
                    is_suspicious=v.get('is_suspicious', False)
                )
                regions.append(model.model_dump())
            except Exception:
                pass
        return regions
    
    def _extract_threads(self, data: Dict) -> List[Dict]:
        """Extract threads from input data"""
        from backend.forensics_engine.analyzer.schemas import ThreadInfoModel
        threads = []
        thread_list = data.get('threads', [])
        for t in thread_list:
            try:
                model = ThreadInfoModel(
                    pid=t.get('pid', 0),
                    tid=t.get('tid', 0),
                    process_name=t.get('process_name'),
                    start_address=t.get('start_address', t.get('start', '0')),
                    state=t.get('state', ''),
                    priority=t.get('priority'),
                    is_suspicious=t.get('is_suspicious', False)
                )
                threads.append(model.model_dump())
            except Exception:
                pass
        return threads

    def _extract_env_vars(self, data: Dict) -> List[Dict]:
        """Extract environment variables from input data"""
        from backend.forensics_engine.analyzer.schemas import EnvironmentVariableModel
        env_vars = []
        raw_list = data.get('environment_variables', [])
        for item in raw_list:
            try:
                model = EnvironmentVariableModel(
                    key=item.get('key', ''),
                    value=item.get('value', '')
                )
                env_vars.append(model.model_dump())
            except Exception:
                pass
        return env_vars
    
    def _extract_hidden_processes(self, data: Dict) -> List[Dict]:
        """Extract hidden processes from input data"""
        from backend.forensics_engine.analyzer.schemas import HiddenProcessModel, RiskLevel
        hidden = []
        hidden_list = data.get('hidden_processes', [])
        psscan = data.get('psscan_results', [])
        processes = data.get('processes', [])
        
        # Find hidden processes by comparing psscan with pslist
        psscan_pids = {p.get('pid') for p in psscan}
        process_pids = {p.get('pid') for p in processes}
        hidden_pids = psscan_pids - process_pids
        
        for p in psscan:
            if p.get('pid') in hidden_pids:
                try:
                    model = HiddenProcessModel(
                        pid=p.get('pid', 0),
                        name=p.get('name', ''),
                        parent_pid=p.get('ppid'),
                        detection_method='psscan vs pslist',
                        severity=RiskLevel.HIGH,
                        is_suspicious=True
                    )
                    hidden.append(model.model_dump())
                except Exception:
                    pass
        
        # Also add explicitly marked hidden processes
        for h in hidden_list:
            try:
                model = HiddenProcessModel(
                    pid=h.get('pid', 0),
                    name=h.get('name', ''),
                    parent_pid=h.get('ppid'),
                    detection_method=h.get('detection_method', 'explicit'),
                    severity=RiskLevel[h.get('severity', 'MEDIUM').upper()] if h.get('severity') else RiskLevel.MEDIUM,
                    is_suspicious=True
                )
                hidden.append(model.model_dump())
            except Exception:
                pass
        return hidden
    
    def _extract_timeline(self, data: Dict) -> List[Dict]:
        """Extract timeline events from input data"""
        from backend.forensics_engine.analyzer.schemas import TimelineEventModel, RiskLevel
        events = []
        timeline_list = data.get('timeline_events', [])
        
        for t in timeline_list:
            try:
                model = TimelineEventModel(
                    timestamp=t.get('timestamp', ''),
                    event_type=t.get('event_type', ''),
                    component=t.get('component', ''),
                    event=t.get('event', ''),
                    severity=RiskLevel[t.get('severity', 'MEDIUM').upper()] if t.get('severity') else RiskLevel.MEDIUM,
                    is_suspicious=t.get('severity') in ['high', 'critical']
                )
                events.append(model.model_dump())
            except Exception:
                pass
        return events
    
    def _extract_crypto(self, data: Dict) -> List[Dict]:
        """Extract crypto materials from input data"""
        from backend.forensics_engine.analyzer.schemas import CryptoMaterialModel, RiskLevel
        materials = []
        crypto_list = data.get('crypto_materials', [])
        
        for c in crypto_list:
            try:
                model = CryptoMaterialModel(
                    key_type=c.get('key_type', ''),
                    location=c.get('location', ''),
                    value=c.get('value', ''),
                    severity=RiskLevel[c.get('severity', 'MEDIUM').upper()] if c.get('severity') else RiskLevel.MEDIUM,
                    is_suspicious=c.get('is_suspicious', False)
                )
                materials.append(model.model_dump())
            except Exception:
                pass
        return materials

    def _convert_severity(self, severity: IndicatorSeverity) -> RiskLevel:
        """Convert detector severity to schema risk level"""
        mapping = {
            IndicatorSeverity.LOW: RiskLevel.LOW,
            IndicatorSeverity.MEDIUM: RiskLevel.MEDIUM,
            IndicatorSeverity.HIGH: RiskLevel.HIGH,
            IndicatorSeverity.CRITICAL: RiskLevel.CRITICAL
        }
        return mapping.get(severity, RiskLevel.MEDIUM)

    def _build_threat_summary(self, all_threats: Dict[str, List]) -> ThreatSummary:
        """Calculates the threat summary based on the final Pydantic models."""
        severity_weights = {
            RiskLevel.LOW: 1,
            RiskLevel.MEDIUM: 3,
            RiskLevel.HIGH: 5,
            RiskLevel.CRITICAL: 8
        }
        
        total_indicators = sum(len(threat_list) for threat_list in all_threats.values())
        severity_score = 0
        
        for threat_list in all_threats.values():
            for threat in threat_list:
                severity_score += severity_weights.get(threat.severity, 1)

        if severity_score >= 25:
            risk_level = RiskLevel.CRITICAL
        elif severity_score >= 15:
            risk_level = RiskLevel.HIGH
        elif severity_score >= 5:
            risk_level = RiskLevel.MEDIUM
        elif total_indicators > 0:
            risk_level = RiskLevel.LOW
        else:
            risk_level = RiskLevel.LOW

        return ThreatSummary(
            total_indicators=total_indicators,
            overall_risk_score=float(severity_score),
            risk_level=risk_level,
            process_anomaly_count=len(all_threats["process_anomalies"]),
            powershell_threat_count=len(all_threats["powershell_threats"]),
            injection_count=len(all_threats["injection_indicators"]),
            ransomware_count=len(all_threats["ransomware_indicators"]),
            rootkit_count=len(all_threats["rootkit_indicators"]),
            c2_count=len(all_threats["c2_indicators"]),
            fileless_count=len(all_threats["fileless_indicators"]),
            handle_count=len(all_threats.get("handle_indicators", [])),
            persistence_count=len(all_threats.get("persistence_indicators", [])),
            masquerading_count=len(all_threats.get("masquerading_indicators", [])),
            lateral_movement_count=len(all_threats.get("lateral_movement_indicators", [])),
            privilege_escalation_count=len(all_threats.get("privilege_escalation_indicators", [])),
            exfiltration_count=len(all_threats.get("exfiltration_indicators", [])),
        )
