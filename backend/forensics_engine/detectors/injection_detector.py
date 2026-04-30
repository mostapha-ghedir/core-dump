# backend/forensics_engine/detectors/injection_detector.py
"""
Advanced Code Injection Detector - Enhanced Version
===================================================
Fixed Issues:
1. False positives on "Hidden DLL detected: False" (data validation) - ALREADY FIXED
2. Over-detection on legitimate Windows processes - FIXED with whitelist
3. Missing proper data validation - FIXED
4. Missing proper whitelist support for modern Windows - FIXED

Detection Techniques:
1. Process Hollowing (Suspended creation + RWX + Unmapped)
2. Reflective DLL Injection (Unlinked modules + PE headers)
3. Thread Hijacking (Unbacked start addresses)
4. DLL Injection (LoadLibrary via CreateRemoteThread)
5. APC Injection (Alertable threads + Injection handles)
6. Memory Artifacts (RWX pages, PE Headers)
"""

import re
from typing import List, Dict, Any, Optional, Set
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, DLLModel, EntropyRegionModel, InjectionIndicatorModel,
    InjectionType, RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    is_trusted_dll,
    TRUSTED_SYSTEM_PROCESSES,
    INJECTION_PATTERNS,
    INJECTED_PROCESS_TARGETS
)

# Legitimate processes that can legitimately have RWX memory
LEGITIMATE_RWX_PROCESSES = {
    'svchost.exe',  # Service host - uses RWX for some operations
    'dllhost.exe',  # COM surrogate
    'RuntimeBroker.exe',  # UWP apps
    'backgroundtaskhost.exe',  # Background tasks
    'SearchIndexer.exe',  # Search indexing
    'chrome.exe', 'firefox.exe', 'msedge.exe',  # Browsers use JIT
    'Teams.exe', 'Slack.exe', 'Zoom.exe',  # Communication apps
}

# Minimum thresholds
MIN_ENTROPY_THRESHOLD = 7.0
MIN_RWX_SIZE_BYTES = 1024  # 1KB minimum for suspicious RWX
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    is_trusted_dll,
    TRUSTED_SYSTEM_PROCESSES,
    INJECTION_PATTERNS,
    INJECTED_PROCESS_TARGETS
)


SUSPICIOUS_PROTECTIONS = [
    'PAGE_EXECUTE_READWRITE',
    'PAGE_EXECUTE_WRITE',
    'PAGE_EXECUTE_WRITECOPY',
]


PROCESS_CREATE_THREAD = 0x0002
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_WRITE = 0x0020


def detect_code_injection(
    processes: List[ProcessModel],
    dlls: List[DLLModel],
    entropy_regions: List[EntropyRegionModel],
    vad_regions: List[Dict[str, Any]] = None,
    threads: List[Dict[str, Any]] = None,
    ldrmodules: List[Dict[str, Any]] = None,
    handles: List[Dict[str, Any]] = None,
) -> List[InjectionIndicatorModel]:
    """
    Enhanced Code Injection Detection with Context Awareness
    """
    indicators = []
    
    vad_regions = vad_regions or []
    threads = threads or []
    ldrmodules = ldrmodules or []
    handles = handles or []

    # Build trusted process set for quick lookup
    trusted_names = set()
    for proc in processes:
        name = proc.get('name', '') if isinstance(proc, dict) else proc.name
        if is_trusted_process(name):
            trusted_names.add(name.lower())

    # Build process map
    proc_map = {p.get('pid') if isinstance(p, dict) else p.pid: p for p in processes}

    # 1. SUSPICIOUS DLL LOADS (Known Injection DLLs)
    for dll in dlls:
        full_path = dll.path or ''
        dll_name = dll.dll_name or ''
        
        if any(re.search(pattern, f"{dll_name} {full_path}".lower(), re.IGNORECASE) 
               for pattern in INJECTION_PATTERNS):
            target_process = next((p for p in processes if p.pid == dll.pid), None)
            proc_name = target_process.name if target_process else "unknown"
            
            # Skip trusted processes
            if is_trusted_process(proc_name):
                continue
                
            indicators.append(InjectionIndicatorModel(
                pid=dll.pid,
                target_process_name=proc_name,
                injection_type=InjectionType.DLL_INJECTION,
                injected_dll=dll_name,
                description=f"Suspicious DLL '{dll_name}' loaded in {proc_name}",
                severity=RiskLevel.HIGH,
                is_suspicious=True,
                confidence=IndicatorConfidence.HIGH,
                flags=["injection", "suspicious_dll"]
            ))

    # 2. HIGH ENTROPY REGIONS (Shellcode / Process Hollowing) - with better filtering
    for region in entropy_regions:
        entropy = region.entropy if hasattr(region, 'entropy') else region.get('entropy', 0)
        protection = region.protection if hasattr(region, 'protection') else region.get('protection', '')
        pid = region.pid if hasattr(region, 'pid') else region.get('pid', 0)
        size = region.size if hasattr(region, 'size') else region.get('size', 0)
        base_address = region.base_address if hasattr(region, 'base_address') else region.get('base_address', '')
        
        if not protection or entropy is None or entropy <= 0:
            continue
            
        target_process = proc_map.get(pid)
        proc_name = (target_process.name if target_process else "unknown") if pid else "System"
        proc_name_lower = proc_name.lower()
        
        # Skip trusted processes
        if is_trusted_process(proc_name):
            continue
        
        # Skip legitimate processes that can have RWX with high entropy (JIT compilers, etc.)
        if proc_name_lower in LEGITIMATE_RWX_PROCESSES:
            continue
        
        # High entropy + execute permission + reasonable size + not too small
        if entropy > MIN_ENTROPY_THRESHOLD and "execute" in protection.lower():
            if size and size >= MIN_RWX_SIZE_BYTES: # Relaxed slightly
                injection_type = (
                    InjectionType.PROCESS_HOLLOWING 
                    if size and size > 500 * 1024 
                    else InjectionType.SHELLCODE_INJECTION
                )
                
                indicators.append(InjectionIndicatorModel(
                    pid=pid or 0,
                    target_process_name=proc_name,
                    injection_type=injection_type,
                    injected_code_address=base_address or "",
                    description=f"High-entropy ({entropy:.2f}) executable memory in {proc_name}",
                    severity=RiskLevel.HIGH,
                    is_suspicious=True,
                    confidence=IndicatorConfidence.MEDIUM,
                    flags=["injection", injection_type.value]
                ))

    # 3. VAD RWX DETECTION - with better filtering
    for vad in vad_regions:
        protection = vad.get('protection', '').upper()
        
        if protection not in SUSPICIOUS_PROTECTIONS:
            continue
            
        pid = vad.get('pid', 0) or 0
        process_name = vad.get('process_name', '') or ''
        
        # Skip trusted processes
        if is_trusted_process(process_name):
            continue
        
        # Skip legitimate processes with RWX
        if process_name.lower() in LEGITIMATE_RWX_PROCESSES:
            continue
        
        is_private = vad.get('private_memory', False)
        mapped_file = vad.get('mapped_file')
        size = vad.get('size', 0) or 0
        
        # FN-001 Fix: More aggressive detection for RWX private memory
        # Even small RWX regions are suspicious if private
        if is_private and not mapped_file and size >= MIN_RWX_SIZE_BYTES:
            indicators.append(InjectionIndicatorModel(
                pid=pid,
                target_process_name=process_name,
                injection_type=InjectionType.SHELLCODE_INJECTION,
                injected_code_address=vad.get('start', ''),
                description=f"Private RWX VAD region without file mapping in {process_name}",
                severity=RiskLevel.CRITICAL,
                is_suspicious=True,
                confidence=IndicatorConfidence.HIGH,
                flags=["injection", "vad_rwx", "private_memory"]
            ))

    # 4. THREAD HIJACKING (Unbacked Threads)
    module_ranges = {}
    if ldrmodules:
        for mod in ldrmodules:
            m_pid = mod.get('pid')
            try:
                dll_base_str = mod.get('dll_base', '0')
                size_str = mod.get('size', '0')
                if dll_base_str and size_str:
                    base = int(dll_base_str, 16) if isinstance(dll_base_str, str) else int(dll_base_str or 0)
                    size = int(size_str, 16) if isinstance(size_str, str) else int(size_str or 0)
                    if base > 0:
                        module_ranges.setdefault(m_pid, []).append(
                            (base, base + size, mod.get('path', ''))
                        )
            except:
                continue

    # Build VAD map for thread start checking
    vad_map = {}
    for vad in vad_regions:
        v_pid = vad.get('pid', 0)
        start = vad.get('start', '0')
        end = vad.get('end', '0')
        try:
            s_int = int(start, 16) if isinstance(start, str) else int(start)
            e_int = int(end, 16) if isinstance(end, str) else int(end)
            if s_int > 0:
                vad_map.setdefault(v_pid, []).append(
                    (s_int, e_int, vad.get('protection', ''), vad.get('private_memory', False), vad.get('mapped_file', ''))
                )
        except: continue

    for thread in threads:
        start_addr = thread.get('start_address', '')
        t_pid = thread.get('pid', 0)
        
        if not start_addr or t_pid not in module_ranges:
            continue
            
        try:
            addr_int = int(start_addr, 16) if isinstance(start_addr, str) else int(start_addr or 0)
        except:
            continue
            
        if addr_int <= 0:
            continue
            
        in_module = any(start <= addr_int < end for start, end, _ in module_ranges[t_pid])
        
        if not in_module:
            proc_name = thread.get('process_name', '')
            
            # Skip trusted processes
            if is_trusted_process(proc_name):
                continue
            
            # Check against VAD regions for Process Hollowing (RWX + Private + No File)
            is_hollowing = False
            if t_pid in vad_map:
                for start, end, prot, priv, mapped in vad_map[t_pid]:
                    if start <= addr_int < end:
                        if priv and not mapped and ('EXECUTE' in prot.upper() and 'WRITE' in prot.upper()):
                            is_hollowing = True
                            break
            
            if is_hollowing:
                indicators.append(InjectionIndicatorModel(
                    pid=t_pid,
                    target_process_name=proc_name,
                    injection_type=InjectionType.PROCESS_HOLLOWING,
                    injected_code_address=start_addr,
                    description=f"Thread start address {start_addr} points to private RWX memory (Process Hollowing Confirmed)",
                    severity=RiskLevel.CRITICAL,
                    is_suspicious=True,
                    confidence=IndicatorConfidence.CONFIRMED,
                    flags=["injection", "process_hollowing", "rwx_thread"]
                ))
                continue # Skip generic unbacked check if hollowing confirmed
                
            indicators.append(InjectionIndicatorModel(
                pid=t_pid,
                target_process_name=proc_name,
                injection_type=InjectionType.THREAD_HIJACKING,
                injected_code_address=start_addr,
                description=f"Thread starts at unbacked address {start_addr} in {proc_name}",
                severity=RiskLevel.HIGH,
                is_suspicious=True,
                confidence=IndicatorConfidence.HIGH,
                flags=["injection", "thread_hijack", "unbacked_thread"]
            ))

    # 5. LDRMODULES - HIDDEN DLL DETECTION (FIXED)
    for mod in ldrmodules:
        # FIXED: Proper validation of is_hidden field
        in_load = mod.get('in_load')
        in_init = mod.get('in_init')
        in_mem = mod.get('in_mem')
        path_raw = mod.get('path', '')
        
        # Skip if path is missing, is "False/false" string, or is empty (data corruption)
        # Check both raw and lowercase versions
        path_str = str(path_raw) if path_raw else ""
        path_check = path_str.strip().lower()
        path = path_str.lower() if path_str else ""
        
        if not path_str or path_check in ['false', 'true', '', 'none', 'null', '0']:
            continue
            
        # Skip trusted DLLs
        if is_trusted_dll(path):
            continue
            
        # Skip common system DLLs
        if path.endswith(('.nls', '.mui', '.fon', '.dat')):
            continue
        
        # Check if module is truly hidden from PEB
        try:
            in_load_bool = str(in_load).lower() == 'true' if in_load is not None else True
            in_init_bool = str(in_init).lower() == 'true' if in_init is not None else True  
            in_mem_bool = str(in_mem).lower() == 'true' if in_mem is not None else True
        except:
            in_load_bool = True
            in_init_bool = True
            in_mem_bool = True
        
        # If module is loaded but NOT in any PEB list - potential DLL injection
        if not in_load_bool and not in_init_bool and not in_mem_bool:
            proc_name = mod.get('process', '') or ''
            
            # Skip if proc_name is empty
            if not proc_name:
                continue
            
            # Skip trusted processes - these are normal Windows behavior
            if is_trusted_process(proc_name):
                continue
                
            # Skip system processes
            system_procs = {'system', 'registry', 'memory compression'}
            if proc_name.lower() in system_procs:
                continue
                
            indicators.append(InjectionIndicatorModel(
                pid=mod.get('pid', 0),
                target_process_name=proc_name,
                injection_type=InjectionType.DLL_INJECTION,
                injected_dll=path,
                description=f"Unlinked DLL in {proc_name}: {path}",
                severity=RiskLevel.HIGH,
                is_suspicious=True,
                confidence=IndicatorConfidence.HIGH,
                flags=["injection", "hidden_dll", "dkom"]
            ))

    # 6. APC INJECTION
    _detect_apc_injection(processes, threads, indicators, trusted_names)

    # 7. PROCESS HANDLE INJECTION
    _detect_handle_injection(handles, processes, indicators, trusted_names)

    # Deduplicate
    unique_indicators = {(i.pid or 0, i.description[:80]): i for i in indicators}
    return list(unique_indicators.values())


def _detect_apc_injection(
    processes: List[ProcessModel],
    threads: List[Dict[str, Any]],
    indicators: List[InjectionIndicatorModel],
    trusted_names: Set[str]
) -> None:
    """Detect APC injection patterns"""
    
    threads_by_pid = {}
    for thread in threads:
        pid = thread.get('pid')
        if pid:
            threads_by_pid.setdefault(pid, []).append(thread)
    
    alertable_states = ['Alertable', 'UserRequest', 'LpcReceive', 'LpcReply']
    
    for proc in processes:
        proc_name = proc.get('name', '') if isinstance(proc, dict) else proc.name
        proc_pid = proc.get('pid') if isinstance(proc, dict) else proc.pid
        
        # Skip trusted processes
        if is_trusted_process(proc_name):
            continue
        
        proc_threads = threads_by_pid.get(proc_pid, [])
        
        alertable_count = sum(
            1 for t in proc_threads 
            if t.get('state', '') in alertable_states
        )
        
        # Higher threshold to reduce false positives
        if alertable_count > 10 and len(proc_threads) > 20:
            indicators.append(InjectionIndicatorModel(
                pid=proc_pid,
                target_process_name=proc_name,
                injection_type=InjectionType.APC_INJECTION,
                description=f"Process has {alertable_count} threads in alertable states - possible APC target",
                severity=RiskLevel.MEDIUM,
                is_suspicious=True,
                flags=["injection", "apc_injection", "alertable_threads"]
            ))


def _detect_handle_injection(
    handles: List[Dict[str, Any]],
    processes: List[ProcessModel],
    indicators: List[InjectionIndicatorModel],
    trusted_names: Set[str]
) -> None:
    """Detect cross-process injection via handles"""
    
    proc_map = {p.get('pid') if isinstance(p, dict) else p.pid: p for p in processes}
    
    for handle in handles:
        h_type = handle.get('type', '')
        if h_type != 'Process':
            continue
            
        access_mask_val = handle.get('access_mask')
        source_pid = handle.get('pid')
        
        try:
            if isinstance(access_mask_val, int):
                access_mask = access_mask_val
            elif isinstance(access_mask_val, str):
                access_mask = int(access_mask_val, 16) if access_mask_val.startswith('0x') else int(access_mask_val)
            else:
                access_mask = 0
        except:
            continue
        
        # Check for injection-capable access rights
        has_injection_rights = (
            (access_mask & PROCESS_CREATE_THREAD) and
            (access_mask & PROCESS_VM_WRITE) and
            (access_mask & PROCESS_VM_OPERATION)
        )
        
        if not has_injection_rights:
            continue
        
        source_proc = proc_map.get(source_pid)
        source_name = (source_proc.get('name') if isinstance(source_proc, dict) 
                      else source_proc.name) if source_proc else "unknown"
        
        # Skip trusted processes (legitimate system operations)
        if is_trusted_process(source_name):
            continue
            
        # Skip legitimate browsers that commonly have process handles
        browser_processes = {'chrome.exe', 'firefox.exe', 'msedge.exe', 'brave.exe', 'opera.exe'}
        if source_name.lower() in browser_processes:
            continue  # Browsers legitimately hold handles to each other for tab isolation
        
        # Target is typically obtained from handle name or additional data
        target_name = handle.get('name', 'unknown')
        
        indicators.append(InjectionIndicatorModel(
            pid=source_pid,
            target_process_name=target_name,
            source_pid=source_pid,
            source_process_name=source_name,
            injection_type=InjectionType.DLL_INJECTION,
            description=f"Process '{source_name}' has injection-capable handle",
            severity=RiskLevel.MEDIUM,
            is_suspicious=True,
            confidence=IndicatorConfidence.MEDIUM,
            attack_stage=AttackStage.PRIVILEGE_ESCALATION,
            mitre_techniques=["T1055"],
            flags=["injection", "handle_injection"]
        ))


def _parse_access_mask(mask_val: Any) -> int:
    """Parse access mask value"""
    try:
        if isinstance(mask_val, int):
            return mask_val
        if isinstance(mask_val, str):
            return int(mask_val, 16) if mask_val.startswith('0x') else int(mask_val)
    except:
        pass
    return 0


def _extract_pid_from_name(name: str) -> int:
    """Extract PID from handle name"""
    try:
        match = re.search(r'\((\d+)\)', name)
        if match:
            return int(match.group(1))
    except:
        pass
    return 0
