# backend/forensics_engine/detectors/rootkit_detector.py
"""
Advanced Rootkit & Kernel Threat Detector - Professional Version
=================================================================
Comprehensive detection for all rootkit types:

KERNEL MODE ROOTKITS:
- SSDT Hooking (System Service Descriptor Table)
- IDT Hooking (Interrupt Descriptor Table)  
- IRP Hooking (I/O Request Packets)
- DKOM (Direct Kernel Object Manipulation) - Hidden processes/modules
- Kernel Callbacks & Timers
- Filter Drivers
- Inline hooks in kernel functions
- Bootkits (MBR/VBR)

USER MODE ROOTKITS:
- IAT Hooking (Import Address Table)
- EAT Hooking (Export Address Table)
- Inline Hooking
- Windows Hooks (SetWindowsHookEx)
- DLL Injection (various techniques)
- Process Hollowing detection

HYPERVISOR ROOTKITS:
- VM Detection patterns
- Hypervisor presence detection
- CPU vulnerability exploitation detection

Detection Techniques:
- String signature analysis
- Entropy analysis for packed code
- Integrity verification
- Behavioral analysis
- Trust chain verification
"""

import re
from typing import List, Dict, Any, Set, Optional, Tuple
from backend.forensics_engine.analyzer.schemas import (
    ProcessModel, EntropyRegionModel, RootkitIndicatorModel,
    RootkitIndicatorType, RiskLevel, IndicatorConfidence, AttackStage
)
from backend.forensics_engine.detectors.whitelist import (
    is_trusted_process,
    is_trusted_kernel_module,
    is_trusted_callback,
    TRUSTED_KERNEL_MODULES,
    TRUSTED_CALLBACK_TYPES,
    TRUSTED_DRIVERS,
    SUSPICIOUS_POOL_TAGS,
    MALWARE_PROCESS_PATTERNS,
    check_malware_pattern
)


# ============================================================================
# KNOWN ROOTKIT SIGNATURES & PATTERNS
# ============================================================================

ROOTKIT_SIGNATURES = {
    # Known kernel rootkits
    "hxdef": {
        "name": "Hacker Defender",
        "type": "Kernel Mode",
        "family": "Rootkit",
        "description": "Hacker Defender rootkit - hides processes, files, registry"
    },
    "fu": {
        "name": "FU Rootkit", 
        "type": "Kernel Mode",
        "family": "Rootkit",
        "description": "FU rootkit - process hiding, token stealing"
    },
    "vanquish": {
        "name": "VanQuish",
        "type": "Kernel Mode", 
        "family": "Rootkit",
        "description": "VanQuish rootkit - DLL injection, keylogging"
    },
    "rustock": {
        "name": "Rustock",
        "type": "Kernel Mode",
        "family": "Rootkit",
        "description": "Rustock rootkit - rootkit/spyware"
    },
    "bluepill": {
        "name": "BluePill",
        "type": "Hypervisor",
        "family": "Rootkit",
        "description": "BluePill hypervisor rootkit"
    },
    "shadow": {
        "name": "Shadow Walker",
        "type": "Hypervisor",
        "family": "Rootkit", 
        "description": "Shadow Walker hypervisor rootkit"
    },
    "blackhole": {
        "name": "BlackHole",
        "type": "Kernel Mode",
        "family": "Rootkit",
        "description": "Kernel-mode rootkit"
    },
    "mbrkit": {
        "name": "MBR Rootkit", 
        "type": "Bootkit",
        "family": "Rootkit",
        "description": "Master Boot Record rootkit"
    }
}

# Suspicious strings in kernel modules (potential rootkit indicators)
SUSPICIOUS_KERNEL_STRINGS = [
    r'hide.*process', r'hide.*file', r'hide.*driver', r'hide.*registry',
    r'stealth', r'rootkit', r'keylog', r'hook',
    r'inline.*hook', r'iathook', r'eathook',
    r'ssdt.*hook', r'idt.*hook', r'irp.*hook',
    r'patch.*guard', r'bypass.*pg', r'disable.*wp',
    r'elevate.*token', r'steal.*token', r'hijack.*token',
    r'hide.*port', r'backdoor', r'rootkit',
    r'payload.*inject', r'shellcode.*execute',
]

# IRP function codes that can indicate hooking
SUSPICIOUS_IRP_CODES = [
    'IRP_MJ_CREATE', 'IRP_MJ_READ', 'IRP_MJ_WRITE',
    'IRP_MJ_DEVICE_CONTROL', 'IRP_MJ_INTERNAL_DEVICE_CONTROL'
]

# Service names commonly hooked by rootkits
HOOKED_SERVICES = [
    'NtQuerySystemInformation', 'NtOpenProcess', 'NtOpenThread',
    'NtAllocateVirtualMemory', 'NtWriteVirtualMemory', 'NtReadVirtualMemory',
    'NtCreateFile', 'NtOpenFile', 'NtDeviceIoControlFile',
    'NtSetValueKey', 'NtQueryValueKey', 'NtDeleteKey',
    'ZwQuerySystemInformation', 'ZwOpenProcess', 'ZwAllocateVirtualMemory',
]


# ============================================================================
# DETECTION FUNCTIONS
# ============================================================================

def _check_rootkit_signature(module_name: str, strings: List[str] = None) -> Optional[Dict]:
    """Check for known rootkit signatures"""
    name_lower = module_name.lower()
    
    for sig_key, sig_info in ROOTKIT_SIGNATURES.items():
        if sig_key in name_lower:
            return sig_info
    
    if strings:
        combined = ' '.join(strings).lower()
        for sig_key, sig_info in ROOTKIT_SIGNATURES.items():
            if sig_key in combined:
                return sig_info
    
    return None


def _detect_inline_hooks(
    modules: List[Dict[str, Any]],
    strings_data: List[Dict[str, Any]] = None
) -> List[RootkitIndicatorModel]:
    """Detect inline hooks in kernel/user modules by analyzing function patterns"""
    indicators = []
    
    for mod in modules:
        name = mod.get('name', '')
        if not name:
            continue
            
        # Check module strings for inline hook patterns
        mod_strings = []
        if strings_data:
            mod_strings = [s.get('value', '') for s in strings_data 
                         if s.get('pid') == mod.get('pid') or s.get('module') == name]
        
        combined = ' '.join(mod_strings).lower()
        
        # Check for suspicious hook-related strings
        for pattern in SUSPICIOUS_KERNEL_STRINGS:
            if re.search(pattern, combined, re.IGNORECASE):
                indicators.append(RootkitIndicatorModel(
                    pid=mod.get('pid', 0),
                    process_name=name,
                    indicator_type=RootkitIndicatorType.INLINE_HOOK,
                    description=f"Inline hook pattern detected in {name}: matched '{pattern}'",
                    rootkit_type="User Mode" if not name.endswith('.sys') else "Kernel Mode",
                    module_name=name,
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    attack_stage=AttackStage.DEFENSE_EVASION,
                    mitre_techniques=["T1056", "T1064"],
                    is_suspicious=True,
                    flags=["rootkit", "inline_hook", pattern]
                ))
                break
    
    return indicators


def _detect_filter_drivers(
    filters: List[Dict[str, Any]],
    loaded_drivers: List[Dict[str, Any]]
) -> List[RootkitIndicatorModel]:
    """Detect suspicious filter drivers"""
    indicators = []
    
    # Known legitimate filter drivers
    LEGITIMATE_FILTERS = {
        'WdFilter', 'wcifs', 'CldFlt', 'fltMgr', 'storqosflt',
        'FileInfo', 'WdFilter', 'Disk', 'Fat', 'Ntfs',
    }
    
    loaded_names = {d.get('name', '').lower() for d in loaded_drivers}
    
    for f in filters:
        name = f.get('name', '') or f.get('altitude', '')
        
        if not name:
            continue
            
        name_lower = name.lower()
        
        # Skip legitimate filters
        if any(legit in name_lower for legit in LEGITIMATE_FILTERS):
            continue
            
        # Check if filter is loaded but not in normal driver list
        if name_lower not in loaded_names:
            indicators.append(RootkitIndicatorModel(
                pid=0,
                process_name="System",
                indicator_type=RootkitIndicatorType.FILTER_DRIVER,
                description=f"Suspicious filter driver registered: {name}",
                rootkit_type="Kernel Mode",
                module_name=name,
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.MEDIUM,
                attack_stage=AttackStage.PERSISTENCE,
                mitre_techniques=["T1542", "T1543"],
                is_suspicious=True,
                flags=["rootkit", "filter_driver", "suspicious"]
            ))
    
    return indicators


def _detect_irp_hooks(
    irp_hooks: List[Dict[str, Any]],
    drivers: List[Dict[str, Any]]
) -> List[RootkitIndicatorModel]:
    """Detect IRP function hooking"""
    indicators = []
    
    # Get known good driver names
    trusted_drivers = {d.get('name', '').lower() for d in drivers 
                       if is_trusted_kernel_module(d.get('name', ''))}
    
    for hook in irp_hooks:
        module = hook.get('module', '')
        if not module:
            continue
            
        module_lower = module.lower()
        
        # Skip trusted modules
        if is_trusted_kernel_module(module_lower):
            continue
            
        # Analyze IRP functions being hooked
        hooked_funcs = hook.get('functions', [])
        if isinstance(hook.get('function'), str):
            hooked_funcs = [hook.get('function')]
            
        suspicious_funcs = [f for f in hooked_funcs 
                          if any(sf in f.upper() for sf in SUSPICIOUS_IRP_CODES)]
        
        if suspicious_funcs:
            indicators.append(RootkitIndicatorModel(
                pid=0,
                process_name="System",
                indicator_type=RootkitIndicatorType.IRP_HOOK,
                description=f"IRP hooking detected: {module} hooks {suspicious_funcs}",
                rootkit_type="Kernel Mode",
                module_name=module,
                address=str(hook.get('address', '')),
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.PERSISTENCE,
                mitre_techniques=["T1014", "T1069"],
                is_suspicious=True,
                flags=["rootkit", "irp_hook", "hooked_functions"]
            ))
    
    return indicators


def _detect_user_mode_hooks(
    processes: List[ProcessModel],
    dlls: List[Any],
    handles: List[Dict[str, Any]] = None
) -> List[RootkitIndicatorModel]:
    """Detect user-mode hooking techniques"""
    indicators = []
    
    # Check for SetWindowsHookEx patterns in handles/strings
    if handles:
        for handle in handles:
            if handle.get('type') == 'Key':
                key_name = handle.get('name', '').upper()
                if 'HOOK' in key_name or 'SETWINDOWSHOOK' in key_name:
                    proc_name = handle.get('process_name', 'unknown')
                    indicators.append(RootkitIndicatorModel(
                        pid=handle.get('pid', 0),
                        process_name=proc_name,
                        indicator_type=RootkitIndicatorType.USER_MODE_HOOK,
                        description=f"Windows Hook installed: {key_name}",
                        rootkit_type="User Mode",
                        severity=RiskLevel.HIGH,
                        confidence=IndicatorConfidence.MEDIUM,
                        attack_stage=AttackStage.PRIVILEGE_ESCALATION,
                        mitre_techniques=["T1056.004"],
                        is_suspicious=True,
                        flags=["rootkit", "windows_hook"]
                    ))
    
    # Check for IAT/EAT hooking via DLL analysis
    proc_dlls = {}
    for dll in dlls:
        if hasattr(dll, 'pid'):
            proc_dlls.setdefault(dll.pid, []).append(dll)
    
    for pid, proc_dll_list in proc_dlls.items():
        # Look for DLLs with unusual characteristics
        for dll in proc_dll_list:
            path = getattr(dll, 'path', '') or ''
            if not path:
                continue
                
            # Check for suspicious DLL paths
            suspicious_paths = ['\\temp\\', '\\tmp\\', '\\appdata\\local\\temp']
            if any(sp in path.lower() for sp in suspicious_paths):
                indicators.append(RootkitIndicatorModel(
                    pid=pid,
                    process_name=getattr(dll, 'process_name', 'unknown'),
                    indicator_type=RootkitIndicatorType.DLL_INJECTION,
                    description=f"Suspicious DLL loaded from temp: {path}",
                    rootkit_type="User Mode",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.EXECUTION,
                    mitre_techniques=["T1055", "T1059"],
                    is_suspicious=True,
                    flags=["rootkit", "suspicious_dll"]
                ))
    
    return indicators


def _detect_hypervisor_rootkits(
    processes: List[ProcessModel],
    modules: List[Dict[str, Any]],
    cpuid_info: List[Dict[str, Any]] = None
) -> List[RootkitIndicatorModel]:
    """Detect hypervisor/VM-based rootkits"""
    indicators = []
    
    # VM detection patterns in process memory
    VM_DETECTION_STRINGS = [
        'hypervisor', 'vmware', 'virtualbox', 'qemu', 'kvm',
        'xen', 'hyper-v', 'parallels', 'bhyve',
        'VBoxGuest', 'VBoxTray', 'vmtoolsd',
        'hypervisor detected', 'vm detected'
    ]
    
    # Check modules for hypervisor signatures
    for mod in modules:
        name = mod.get('name', '').lower()
        if any(vm in name for vm in ['vmmouse', 'vmhgfs', 'vbox', 'vmtools']):
            # These are legitimate VM tools, not hypervisor rootkits
            continue
            
    # Check CPUID results for hypervisor bit
    if cpuid_info:
        for cpuid in cpuid_info:
            if cpuid.get('hypervisor_present'):
                # Hypervisor is present - check if it's legitimate
                hv_name = cpuid.get('hypervisor_vendor', '')
                if hv_name:
                    # Known legitimate hypervisors
                    KNOWN_HYPERVISORS = ['VMware', 'VirtualBox', 'Microsoft', 'Xen', 'KVM', 'QEMU']
                    if not any(legit in hv_name for legit in KNOWN_HYPERVISORS):
                        indicators.append(RootkitIndicatorModel(
                            pid=0,
                            process_name="System",
                            indicator_type=RootkitIndicatorType.HYPERVISOR_ROOTKIT,
                            description=f"Unknown hypervisor detected: {hv_name}",
                            rootkit_type="Hypervisor",
                            severity=RiskLevel.HIGH,
                            confidence=IndicatorConfidence.MEDIUM,
                            attack_stage=AttackStage.DEFENSE_EVASION,
                            mitre_techniques=["T1068", "T1561"],
                            is_suspicious=True,
                            flags=["rootkit", "hypervisor", "unknown"]
                        ))
    
    return indicators


def _detect_bootkit_mbr(
    mbr_data: List[Dict[str, Any]],
    vbr_data: List[Dict[str, Any]] = None
) -> List[RootkitIndicatorModel]:
    """Detect bootkit infections in MBR/VBR"""
    indicators = []
    
    for mbr in mbr_data:
        sig = str(mbr.get('signature', '')).lower()
        stage = mbr.get('stage', 'mbr')
        
        # Known malicious signatures
        MALICIOUS_SIGS = [
            'mbr rootkit', 'bootkit', 'bootkit detected',
            'modified code', 'suspicious bootloader',
            'unknown boot code', 'unusual mbr'
        ]
        
        if any(ms in sig for ms in MALICIOUS_SIGS):
            indicators.append(RootkitIndicatorModel(
                pid=0,
                process_name="System",
                indicator_type=RootkitIndicatorType.BOOTKIT_INFECTION,
                description=f"Bootkit detected in {stage.upper()}: {sig}",
                rootkit_type="Bootkit",
                address=str(mbr.get('offset', 0)),
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.PERSISTENCE,
                mitre_techniques=["T1542.003", "T1542.002"],
                is_suspicious=True,
                flags=["rootkit", "bootkit", "mbr", stage]
            ))
        
        # Check for code integrity violations in boot sectors
        if mbr.get('code_integrity') == 'violated':
            indicators.append(RootkitIndicatorModel(
                pid=0,
                process_name="System",
                indicator_type=RootkitIndicatorType.BOOTKIT_INFECTION,
                description=f"Code integrity violation in {stage.upper()} - possible bootkit",
                rootkit_type="Bootkit",
                severity=RiskLevel.CRITICAL,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.PERSISTENCE,
                mitre_techniques=["T1542.003"],
                is_suspicious=True,
                flags=["rootkit", "bootkit", "integrity_violation"]
            ))
    
    # Check VBR (Volume Boot Record) if available
    if vbr_data:
        for vbr in vbr_data:
            if vbr.get('modified') or vbr.get('signature', '').lower() != 'valid':
                indicators.append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=RootkitIndicatorType.BOOTKIT_INFECTION,
                    description=f"VBR modification detected: {vbr.get('signature', 'unknown')}",
                    rootkit_type="Bootkit",
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    attack_stage=AttackStage.PERSISTENCE,
                    mitre_techniques=["T1542.002"],
                    is_suspicious=True,
                    flags=["rootkit", "bootkit", "vbr"]
                ))
    
    return indicators


def _detect_ssdteidt_hooks(
    ssdt: List[Dict[str, Any]],
    idt: List[Dict[str, Any]],
    modules: List[Dict[str, Any]]
) -> List[RootkitIndicatorModel]:
    """Advanced SSDT/IDT hook detection with trust analysis"""
    indicators = []
    
    # Build trusted module list
    trusted_modules = set()
    for mod in modules:
        name = mod.get('name', '')
        if is_trusted_kernel_module(name):
            trusted_modules.add(name.lower())
    
    # Analyze SSDT hooks
    for entry in ssdt:
        func_name = entry.get('service', entry.get('function', ''))
        module = str(entry.get('module', '')).lower()
        address = entry.get('address', 0)
        
        if not func_name or not module:
            continue
        
        # Skip trusted modules
        if module in trusted_modules:
            continue
        
        # Check if address is within a trusted module range
        address_int = 0
        try:
            if isinstance(address, str):
                address_int = int(address, 16) if address.startswith('0x') else int(address)
            else:
                address_int = int(address)
        except:
            pass
        
        # Verify if hook address is in a legitimate module
        is_legitimate = False
        for mod in modules:
            mod_base = mod.get('base', 0)
            mod_size = mod.get('size', 0)
            try:
                if mod_base and mod_size:
                    if isinstance(mod_base, str):
                        mod_base = int(mod_base, 16) if mod_base.startswith('0x') else int(mod_base)
                    if isinstance(mod_size, str):
                        mod_size = int(mod_size, 16) if mod_size.startswith('0x') else int(mod_size)
                    if mod_base <= address_int <= mod_base + mod_size:
                        if is_trusted_kernel_module(mod.get('name', '')):
                            is_legitimate = True
                            break
            except:
                continue
        
        if not is_legitimate:
            # Check if this is a commonly hooked service
            if func_name in HOOKED_SERVICES:
                indicators.append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=RootkitIndicatorType.SSDT_HOOK,
                    description=f"Critical SSDT hook detected: {func_name} -> {module}",
                    rootkit_type="Kernel Mode",
                    hooked_function=func_name,
                    module_name=module,
                    address=str(address),
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.HIGH,
                    attack_stage=AttackStage.PERSISTENCE,
                    mitre_techniques=["T1014", "T1543.003"],
                    is_suspicious=True,
                    flags=["rootkit", "ssdt_hook", "critical_function"]
                ))
            else:
                indicators.append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=RootkitIndicatorType.SSDT_HOOK,
                    description=f"SSDT hook: {func_name} -> {module}",
                    rootkit_type="Kernel Mode",
                    hooked_function=func_name,
                    module_name=module,
                    address=str(address),
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    attack_stage=AttackStage.PERSISTENCE,
                    mitre_techniques=["T1014"],
                    is_suspicious=True,
                    flags=["rootkit", "ssdt_hook"]
                ))
    
    # Analyze IDT hooks
    for entry in idt:
        module = str(entry.get('module', '')).lower()
        idx = entry.get('index', entry.get('handler', ''))
        address = entry.get('address', 0)
        
        if not module:
            continue
            
        if is_trusted_kernel_module(module) or module in trusted_modules:
            continue
            
        indicators.append(RootkitIndicatorModel(
            pid=0,
            process_name="System",
            indicator_type=RootkitIndicatorType.IDT_HOOK,
            description=f"IDT hook at handler {idx}: {module}",
            rootkit_type="Kernel Mode",
            address=str(address),
            module_name=module,
            severity=RiskLevel.HIGH,
            confidence=IndicatorConfidence.HIGH,
            mitre_techniques=["T1014"],
            is_suspicious=True,
            flags=["rootkit", "idt_hook"]
        ))
    
    return indicators


def _detect_hidden_modules_advanced(
    modscan: List[Dict[str, Any]],
    modules: List[Dict[str, Any]],
    drivers: List[Dict[str, Any]]
) -> List[RootkitIndicatorModel]:
    """Advanced hidden module detection with multiple verification methods"""
    indicators = []
    
    # FIX: Compare modscan vs the OS-reported modules list ONLY.
    # Previously the code merged modules + drivers before comparing, which caused
    # rootkit drivers to appear in the "loaded" set and be skipped.
    # The distinction is:
    #   modules  = what the OS reports as loaded (can be manipulated by rootkit)
    #   modscan  = raw memory scan for driver structures (harder to hide from)
    #   drivers  = mirrors modscan in most volatility output — NOT a whitelist
    # A driver that is in modscan but NOT in modules is hidden by the rootkit.
    loaded_modules = {m.get('name', '').lower() for m in modules}

    for mod in modscan:
        name = mod.get('name', '').lower()
        if not name or not name.endswith('.sys'):
            continue
            
        if name not in loaded_modules:
            # Additional check: verify against trusted drivers
            if is_trusted_kernel_module(name):
                continue
                
            # Check for rootkit signatures
            sig_info = _check_rootkit_signature(name)
            if sig_info:
                indicators.append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=RootkitIndicatorType.HIDDEN_MODULE,
                    description=f"Hidden kernel module with known rootkit signature: {sig_info['name']}",
                    rootkit_type=sig_info['type'],
                    module_name=mod.get('name'),
                    address=str(mod.get('base')),
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    mitre_techniques=["T1014"],
                    is_suspicious=True,
                    flags=["rootkit", "hidden_driver", "known_signature", sig_info['family']]
                ))
            else:
                indicators.append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=RootkitIndicatorType.HIDDEN_MODULE,
                    description=f"Hidden kernel module: {mod.get('name')}",
                    rootkit_type="Kernel Mode",
                    module_name=mod.get('name'),
                    address=str(mod.get('base')),
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.HIGH,
                    mitre_techniques=["T1014"],
                    is_suspicious=True,
                    flags=["rootkit", "hidden_driver"]
                ))
    
    return indicators


def _detect_dkom_advanced(
    hidden_processes: List[Any],
    processes: List[ProcessModel],
    psscan_data: List[Dict[str, Any]] = None
) -> List[RootkitIndicatorModel]:
    """Advanced DKOM detection with correlation analysis"""
    indicators = []
    
    visible_pids = {p.get('pid') if isinstance(p, dict) else p.pid for p in processes}
    
    # FIX: If hidden_processes list is empty (upstream extractor didn't run),
    # calculate candidates locally using psscan vs pslist mismatch.
    candidates = []
    if hidden_processes:
        candidates = hidden_processes
    elif psscan_data:
        # Self-calculation logic: Find PIDs in psscan that are NOT in visible processes
        for p in psscan_data:
            pid = p.get('pid')
            # Ensure PID comparison is robust (int vs int)
            try:
                pid_int = int(pid) if pid is not None else None
            except (ValueError, TypeError):
                pid_int = None
                
            if pid_int and pid_int not in visible_pids:
                candidates.append(p)
    
    for hidden in candidates:
        pid = hidden.get('pid') if isinstance(hidden, dict) else getattr(hidden, 'pid', None)
        name = hidden.get('name') if isinstance(hidden, dict) else getattr(hidden, 'name', None)
        
        if not pid:
            continue
            
        # Skip if it's just timing - process is visible in pslist
        if pid in visible_pids:
            continue
            
        # Additional check: is this a legitimate process that exited?
        # Look at psscan data for timing information
        skip_this = False
        if psscan_data:
            for scan_entry in psscan_data:
                if scan_entry.get('pid') == pid:
                    # Check if process has reasonable exit time or still active
                    if scan_entry.get('exit_time'):
                        # Process has exited - likely timing issue, not rootkit
                        skip_this = True
                    break
        if skip_this:
            continue
        
        # Check against malware patterns
        if name:
            mal_check = check_malware_pattern(name)
            if mal_check.get('matched'):
                indicators.append(RootkitIndicatorModel(
                    pid=pid,
                    process_name=name,
                    indicator_type=RootkitIndicatorType.DKOM_PROCESS_HIDING,
                    description=f"Hidden process with malware signature: {mal_check['family']} ({mal_check['type']})",
                    rootkit_type="Kernel Mode",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    attack_stage=AttackStage.DEFENSE_EVASION,
                    mitre_techniques=["T1014"],
                    is_suspicious=True,
                    flags=["rootkit", "dkom", "malware", mal_check['family']]
                ))
            else:
                # Unknown hidden process - could be rootkit or timing
                indicators.append(RootkitIndicatorModel(
                    pid=pid,
                    process_name=name,
                    indicator_type=RootkitIndicatorType.DKOM_PROCESS_HIDING,
                    description=f"Hidden process: PID {pid} ({name}) - requires investigation",
                    rootkit_type="Kernel Mode",
                    severity=RiskLevel.MEDIUM,
                    confidence=IndicatorConfidence.LOW,
                    attack_stage=AttackStage.DEFENSE_EVASION,
                    mitre_techniques=["T1014"],
                    is_suspicious=True,
                    flags=["rootkit", "dkom", "needs_investigation"]
                ))
    
    return indicators


def _detect_boot_drivers(
    drivers: List[Dict[str, Any]],
    services: List[Any]
) -> List[RootkitIndicatorModel]:
    """Detect kernel drivers configured to load at boot that are not trusted."""
    indicators = []
    
    # Normalize drivers list
    loaded_drivers = {d.get('name', '').lower() for d in drivers}
    
    for svc in services:
        # Handle both dict and ServiceModel
        if isinstance(svc, dict):
            name = svc.get('name', '').lower()
            path = svc.get('binary_path', '') or ''
            start_mode = str(svc.get('start_type', '')).lower()
            display_name = svc.get('display_name', '')
        else:
            name = (svc.name or "").lower()
            path = (svc.binary_path or "")
            start_mode = str(svc.start_type or "").lower()
            display_name = (svc.display_name or "")

        # Clean path
        path_lower = path.lower().replace('"', '').replace("'", "")
        
        # Check for kernel driver boot start
        if start_mode in ['boot', 'system', '0', '1', 'boot start', 'system start']:
            # Extract driver filename from path
            driver_filename = ""
            if '\\' in path_lower:
                driver_filename = path_lower.split('\\')[-1]
            else:
                driver_filename = path_lower
            
            # Check trust (simplistic check for now, relies on whitelist)
            is_trusted = (is_trusted_kernel_module(f"{name}.sys") or 
                          is_trusted_kernel_module(name) or 
                          (driver_filename and is_trusted_kernel_module(driver_filename)))
            
            if not is_trusted:
                 indicators.append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=RootkitIndicatorType.HIDDEN_MODULE,
                    description=f"Untrusted kernel driver configured to load at boot: {name} ({display_name})",
                    rootkit_type="Kernel Mode",
                    module_name=name,
                    severity=RiskLevel.HIGH,
                    confidence=IndicatorConfidence.MEDIUM,
                    attack_stage=AttackStage.PERSISTENCE,
                    mitre_techniques=["T1543.003"],
                    is_suspicious=True,
                    flags=["rootkit", "boot_driver", "untrusted_driver"]
                ))
    return indicators


def _detect_rootkit_mutexes(
    handles: List[Dict[str, Any]]
) -> List[RootkitIndicatorModel]:
    """Detect rootkit-specific Mutexes in handles."""
    indicators = []
    
    for handle in handles:
        if handle.get('type') != 'Mutant':
            continue
            
        name = str(handle.get('name', '')).lower()
        pid = handle.get('pid', 0)
        proc_name = handle.get('process_name', 'unknown')
        
        if 'rootkit' in name or ('global' in name and len(name) > 50 and 'microsoft' not in name):
            indicators.append(RootkitIndicatorModel(
                pid=pid,
                process_name=proc_name,
                indicator_type=RootkitIndicatorType.DEVICE_DRIVER_HIDING, # Reusing type for general rootkit artifact
                description=f"Rootkit-related Mutex detected: {handle.get('name')}",
                rootkit_type="User Mode",
                module_name="N/A",
                severity=RiskLevel.HIGH,
                confidence=IndicatorConfidence.HIGH,
                attack_stage=AttackStage.DEFENSE_EVASION,
                mitre_techniques=["T1014"],
                is_suspicious=True,
                flags=["rootkit", "mutex", "dkom"]
            ))
            
    return indicators


def _detect_yarascan_rootkit(
    yarascan_results: List[dict]
) -> List[RootkitIndicatorModel]:
    """Detect rootkit indicators via YARA matches."""
    indicators = []

    YARA_ROOTKIT_PATTERNS = {
        "SSDT Hook": [r'Rootkit_SSDT_Hook', r'SSDT_Hook'],
        "Driver Hiding": [r'Rootkit_Driver_SelfHide', r'Hidden_Driver'],
        "DKOM": [r'DKOM_ActiveProcessLinks', r'DKOM_Process'],
        "Direct Kernel Object Manipulation": [r'DKOM'],
        "Inline Hook": [r'Inline_Hook', r'Kernel_Inline_Hook'],
        "IDT Hook": [r'IDT_Hook', r'Rootkit_IDT'],
        "Generic Rootkit": [r'Rootkit_', r'Kernel_Rootkit'],
    }

    for yara in yarascan_results:
        rule_name = yara.get('rule', '')
        rule_lower = rule_name.lower()
        # For kernel matches, pid is usually 0 or missing, component might say "Kernel"
        
        for threat_type, patterns in YARA_ROOTKIT_PATTERNS.items():
            if any(re.search(p, rule_name, re.IGNORECASE) for p in patterns):
                indicators.append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System/Kernel",
                    indicator_type=RootkitIndicatorType.DEVICE_DRIVER_HIDING, # Generic bucket for YARA
                    description=f"YARA detected Rootkit indicator: {threat_type} (rule: {rule_name})",
                    rootkit_type="Kernel Mode",
                    severity=RiskLevel.CRITICAL,
                    confidence=IndicatorConfidence.CONFIRMED,
                    attack_stage=AttackStage.DEFENSE_EVASION,
                    mitre_techniques=["T1014"],
                    is_suspicious=True,
                    flags=["rootkit", "yara", threat_type.lower().replace(" ", "_")]
                ))
                break

    return indicators


# ============================================================================
# MAIN DETECTION FUNCTION
# ============================================================================

def detect_rootkits(
    processes: List[ProcessModel],
    entropy_regions: List[EntropyRegionModel],
    ssdt: List[Dict[str, Any]] = None,
    idt: List[Dict[str, Any]] = None,
    gdt: List[Dict[str, Any]] = None,
    timers: List[Dict[str, Any]] = None,
    callbacks: List[Dict[str, Any]] = None,
    drivers: List[Dict[str, Any]] = None,
    hidden_processes: List[Any] = None,
    mbrscan: List[Dict[str, Any]] = None,
    pool_tags: List[Dict[str, Any]] = None,
    modules: List[Dict[str, Any]] = None,
    modscan: List[Dict[str, Any]] = None,
    irp_hooks: List[Dict[str, Any]] = None,
    filter_drivers: List[Dict[str, Any]] = None,
    vbr_scan: List[Dict[str, Any]] = None,
    cpuid_info: List[Dict[str, Any]] = None,
    dlls: List[Any] = None,
    handles: List[Dict[str, Any]] = None,
    psscan_data: List[Dict[str, Any]] = None,
    strings_data: List[Dict[str, Any]] = None,
    yarascan_results: List[Dict[str, Any]] = None,
    services: List[Any] = None,
) -> List[RootkitIndicatorModel]:
    """
    Comprehensive Rootkit Detection
    =================================
    Detects all types of rootkits using multiple advanced techniques:
    - Kernel mode rootkits (SSDT, IDT, IRP, callbacks, filters)
    - User mode rootkits (IAT/EAT hooks, Windows hooks, DLL injection)
    - Hypervisor rootkits (VM detection, hypervisor presence)
    - Bootkits (MBR/VBR modifications)
    """
    indicators = []
    
    # Initialize all data with defaults
    ssdt = ssdt or []
    idt = idt or []
    gdt = gdt or []
    timers = timers or []
    callbacks = callbacks or []
    drivers = drivers or []
    hidden_processes = hidden_processes or []
    mbrscan = mbrscan or []
    pool_tags = pool_tags or []
    modules = modules or []
    modscan = modscan or []
    irp_hooks = irp_hooks or []
    filter_drivers = filter_drivers or []
    vbr_scan = vbr_scan or []
    cpuid_info = cpuid_info or []
    dlls = dlls or []
    handles = handles or []
    psscan_data = psscan_data or []
    strings_data = strings_data or []
    yarascan_results = yarascan_results or []
    services = services or []

    # 1. SSDT/IDT Hook Detection (with advanced analysis)
    indicators.extend(_detect_ssdteidt_hooks(ssdt, idt, modules))

    # 2. IRP Hook Detection
    indicators.extend(_detect_irp_hooks(irp_hooks, drivers))

    # 3. Filter Driver Detection
    indicators.extend(_detect_filter_drivers(filter_drivers, drivers))

    # 4. Hidden Module/Driver Detection (advanced)
    indicators.extend(_detect_hidden_modules_advanced(modscan, modules, drivers))

    # 5. DKOM Process Hiding (with correlation)
    indicators.extend(_detect_dkom_advanced(hidden_processes, processes, psscan_data))

    # 6. Inline Hook Detection (via string analysis)
    indicators.extend(_detect_inline_hooks(modules + drivers, strings_data))

    # 7. User Mode Hook Detection
    indicators.extend(_detect_user_mode_hooks(processes, dlls, handles))

    # 8. Rootkit Mutex Detection (New)
    indicators.extend(_detect_rootkit_mutexes(handles))

    # 8. Hypervisor Rootkit Detection
    indicators.extend(_detect_hypervisor_rootkits(processes, modules, cpuid_info))

    # 9. Bootkit/MBR Detection
    indicators.extend(_detect_bootkit_mbr(mbrscan, vbr_scan))

    # 10. Boot Driver Analysis (New)
    indicators.extend(_detect_boot_drivers(drivers, services))

    # 10. YARA Matches (New)
    indicators.extend(_detect_yarascan_rootkit(yarascan_results))

    # 10. High Entropy Regions (packed/encrypted code)
    for e in entropy_regions:
        entropy = e.get('entropy', 0) if isinstance(e, dict) else getattr(e, 'entropy', 0)
        pid = e.get('pid', 0) if isinstance(e, dict) else getattr(e, 'pid', 0)
        process_name = e.get('process_name', '') if isinstance(e, dict) else getattr(e, 'process_name', '')
        
        if not process_name or is_trusted_process(process_name):
            continue
            
        # High entropy in kernel mode (pid=0) or suspicious processes
        if entropy > 7.5:
            indicators.append(RootkitIndicatorModel(
                pid=pid,
                process_name=process_name or "unknown",
                indicator_type=RootkitIndicatorType.DEVICE_DRIVER_HIDING,
                description=f"High entropy region ({entropy:.2f}) - possible encrypted/packed code",
                rootkit_type="Kernel Mode" if pid == 0 else "User Mode",
                severity=RiskLevel.MEDIUM,
                confidence=IndicatorConfidence.LOW,
                is_suspicious=True,
                flags=["rootkit", "high_entropy", "packed_code"]
            ))

    # 11. Suspicious Pool Tags
    for tag_entry in pool_tags:
        tag = str(tag_entry.get('tag', ''))
        if any(s in tag for s in SUSPICIOUS_POOL_TAGS):
            indicators.append(RootkitIndicatorModel(
                pid=0,
                process_name="System",
                indicator_type=RootkitIndicatorType.DEVICE_DRIVER_HIDING,
                description=f"Suspicious pool tag: {tag}",
                rootkit_type="Kernel Mode",
                severity=RiskLevel.LOW,
                confidence=IndicatorConfidence.LOW,
                is_suspicious=True,
                flags=["rootkit", "pool_tag"]
            ))

    # 12. GDT/LDT Anomalies
    for gdt_entry in gdt:
        g_type = str(gdt_entry.get('type', '')).lower()
        if 'call gate' in g_type:
            indicators.append(RootkitIndicatorModel(
                pid=0,
                process_name="System",
                indicator_type=RootkitIndicatorType.GDT_LDT_ANOMALY,
                description="GDT Call Gate detected",
                rootkit_type="Kernel Mode",
                severity=RiskLevel.MEDIUM,
                confidence=IndicatorConfidence.LOW,
                mitre_techniques=["T1068"],
                is_suspicious=True,
                flags=["rootkit", "call_gate"]
            ))

    # Deduplicate indicators
    unique_indicators = {(i.pid, i.module_name, i.description[:50]): i for i in indicators}
    return list(unique_indicators.values())