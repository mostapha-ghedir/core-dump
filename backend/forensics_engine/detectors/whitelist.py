"""
backend/forensics_engine/detectors/whitelist.py
Centralized Whitelist & Known Goods Database
Implements fixes for FP-001, FP-002, FP-004
"""

import os
import re

# FP-001: Core System Processes whitelist
# Format: {process_name: {'paths': [allowed_paths], 'parents': [allowed_parent_names]}}
SYSTEM_PROCESS_WHITELIST = {
    'system': {
        'paths': [],
        'parents': [] 
    },
    'registry': {
        'paths': [],
        'parents': [] 
    },
    'memory compression': {
        'paths': [],
        'parents': [] 
    },
    'smss.exe': {
        'paths': [r'C:\Windows\System32\smss.exe', r'\SystemRoot\System32\smss.exe'],
        'parents': ['System', 'smss.exe'] # smss can be parent of itself in session 0/1
    },
    'csrss.exe': {
        'paths': [r'C:\Windows\System32\csrss.exe', r'\SystemRoot\System32\csrss.exe'],
        'parents': ['smss.exe', 'csrss.exe'] # Started by smss, but sometimes shows itself in tool output
    },
    'wininit.exe': {
        'paths': [r'C:\Windows\System32\wininit.exe', r'\SystemRoot\System32\wininit.exe'],
        'parents': ['smss.exe']
    },
    'services.exe': {
        'paths': [r'C:\Windows\System32\services.exe', r'\SystemRoot\System32\services.exe'],
        'parents': ['wininit.exe']
    },
    'lsass.exe': {
        'paths': [r'C:\Windows\System32\lsass.exe', r'\SystemRoot\System32\lsass.exe'],
        'parents': ['wininit.exe']
    },
    'lsm.exe': {
        'paths': [r'C:\Windows\System32\lsm.exe', r'\SystemRoot\System32\lsm.exe'],
        'parents': ['wininit.exe']
    },
    'svchost.exe': {
        'paths': [r'C:\Windows\System32\svchost.exe', r'\SystemRoot\System32\svchost.exe'],
        'parents': ['services.exe']
    },
    'winlogon.exe': {
        'paths': [r'C:\Windows\System32\winlogon.exe', r'\SystemRoot\System32\winlogon.exe'],
        'parents': ['smss.exe']
    },
    'explorer.exe': {
        'paths': [r'C:\Windows\explorer.exe', r'\SystemRoot\explorer.exe'],
        'parents': ['userinit.exe', 'winlogon.exe'] # userinit usually starts it
    },
    'spoolsv.exe': {
        'paths': [r'C:\Windows\System32\spoolsv.exe', r'\SystemRoot\System32\spoolsv.exe'],
        'parents': ['services.exe']
    }
}

# Set of trusted system processes for quick lookup
TRUSTED_SYSTEM_PROCESSES = {name.lower() for name in SYSTEM_PROCESS_WHITELIST.keys()}

# Additional trusted system processes that might not be in the detailed whitelist
TRUSTED_SYSTEM_PROCESSES.update({'idle', 'system idle process', 'secure system'})


# FP-002: Known Network Applications (Non-browser)
# Format: {process_name: [allowed_path_patterns]}
KNOWN_NET_APPS = {
    'Teams.exe': [r'AppData\Local\Microsoft\Teams'],
    'OneDrive.exe': [r'AppData\Local\Microsoft\OneDrive'],
    'Slack.exe': [r'AppData\Local\slack'],
    'Zoom.exe': [r'AppData\Roaming\Zoom'],
    'Discord.exe': [r'AppData\Local\Discord'],
    'Skype.exe': [r'Program Files', r'Program Files (x86)'],
    'Spotify.exe': [r'AppData\Roaming\Spotify'],
    'Code.exe': [r'AppData\Local\Programs\Microsoft VS Code'],
    'chrome.exe': [r'Program Files'],
    'firefox.exe': [r'Program Files'],
    'msedge.exe': [r'Program Files'],
}

# Known Injection Targets
INJECTED_PROCESS_TARGETS = [
    'explorer.exe', 'svchost.exe', 'lsass.exe', 'winlogon.exe', 'regsvr32.exe',
    'rundll32.exe', 'notepad.exe', 'calc.exe', 'spoolsv.exe', 'taskmgr.exe'
]

# Known Injection Patterns (DLL names or paths)
INJECTION_PATTERNS = [
    r'reflective', r'inject', r'payload', r'shellcode', r'beacon',
    r'cobalt', r'meterpreter', r'grunt', r'sliver', r'havoc',
    r'mimikatz', r'empire', r'covenant', r'brute', r'ratel'
]

# Trusted DLLs (System DLLs)
TRUSTED_DLLS = [
    r'kernel32.dll', r'ntdll.dll', r'user32.dll', r'gdi32.dll',
    r'advapi32.dll', r'msvcrt.dll', r'ws2_32.dll', r'rpcrt4.dll',
    r'shell32.dll', r'ole32.dll', r'oleaut32.dll', r'comctl32.dll',
    r'shlwapi.dll', r'crypt32.dll', r'wintrust.dll', r'imagehlp.dll',
    r'version.dll', r'imm32.dll', r'winmm.dll', r'psapi.dll'
]

# Paths that are generally suspicious for autorun entries or executables
SUSPICIOUS_PATHS = [
    r'\appdata\local\temp',
    r'\appdata\roaming',
    r'\users\public',
    r'\windows\temp',
    r'\downloads',
]

# FP-004: Windows Defender Services
DEFENDER_SERVICES = {
    'MsMpEng.exe': [r'ProgramData\Microsoft\Windows Defender', r'Program Files\Windows Defender'],
    'NisSrv.exe': [r'ProgramData\Microsoft\Windows Defender', r'Program Files\Windows Defender'],
    'WdNisSvc': [r'ProgramData\Microsoft\Windows Defender', r'Program Files\Windows Defender'], # Service Name
    'WinDefend': [r'ProgramData\Microsoft\Windows Defender', r'Program Files\Windows Defender'], # Service Name
    'SecurityHealthService.exe': [r'Windows\System32'],
}

# Malware process patterns for check_malware_pattern
MALWARE_PROCESS_PATTERNS = {
    "Ransomware": [r'wannacry', r'encrypt', r'crypt', r'lockbit', r'darkside', r'revil', r'ryuk', r'conti', r'maze'],
    "Trojan": [r'trojan', r'agent', r'backdoor', r'spyware', r'keylogger', r'stealer', r'emotet', r'trickbot'],
    "Rootkit": [r'rootkit', r'hacker', r'defender', r'protect', r'shield'],
}

def is_trusted_process(process_name: str, process_path: str = None, parent_name: str = None) -> bool:
    """
    Validates if a process is a trusted system process based on name, path, and parent.
    Implements fix for FP-001.
    """
    if not process_name:
        return False
        
    proc_lower = process_name.lower()
    
    # Check against System Process Whitelist
    if proc_lower in [k.lower() for k in SYSTEM_PROCESS_WHITELIST.keys()]:
        # If we have path/parent info, validate them
        trusted_info = None
        for k, v in SYSTEM_PROCESS_WHITELIST.items():
            if k.lower() == proc_lower:
                trusted_info = v
                break
        
        if not trusted_info:
            return False
            
        # Validate Path (if provided)
        path_valid = True
        if process_path:
            path_valid = False
            norm_path = process_path.lower().replace('/', '\\')
            for allowed in trusted_info['paths']:
                # Basic check: trusted path should be at the end of the provided path
                # e.g., C:\Windows\System32\smss.exe ends with Windows\System32\smss.exe
                # We do a loose check to handle drive letter differences or \SystemRoot\
                allowed_part = allowed.lower().replace('c:', '').replace('\\systemroot', '')
                if allowed_part in norm_path:
                    path_valid = True
                    break
        
        # Validate Parent (if provided)
        parent_valid = True
        if parent_name:
            parent_valid = False
            parent_lower = parent_name.lower()
            for allowed_parent in trusted_info['parents']:
                if allowed_parent.lower() in parent_lower:
                    parent_valid = True
                    break
        
        return path_valid and parent_valid

    return False

def is_known_network_app(process_name: str, process_path: str = None) -> bool:
    """
    Checks if a process is a known legitimate network application (Teams, OneDrive, etc.).
    Implements fix for FP-002.
    """
    if not process_name:
        return False
        
    proc_lower = process_name.lower()
    
    for app, paths in KNOWN_NET_APPS.items():
        if app.lower() == proc_lower:
            if not process_path:
                return True # Assume true if no path provided (less secure but reduces FPs)
            
            norm_path = process_path.lower().replace('/', '\\')
            for allowed_pattern in paths:
                if allowed_pattern.lower() in norm_path:
                    return True
                    
    return False

def is_trusted_dll(dll_path: str) -> bool:
    """
    Checks if a DLL is a trusted system DLL.
    """
    if not dll_path:
        return False
    
    dll_path_lower = dll_path.lower()
    
    # Check against trusted list
    for trusted in TRUSTED_DLLS:
        if trusted.lower() in dll_path_lower:
            return True
            
    # Check common system paths
    if dll_path_lower.startswith(r'c:\windows\system32\\') or \
       dll_path_lower.startswith(r'c:\windows\syswow64\\') or \
       dll_path_lower.startswith(r'c:\windows\system32') or \
       dll_path_lower.startswith(r'c:\windows\syswow64'):
       return True
       
    return False

def check_malware_pattern(name: str, cmdline: str = None) -> dict:
    """
    Checks if a process name or command line matches known malware patterns.
    """
    name_lower = name.lower()
    cmdline_lower = (cmdline or "").lower()
    
    for family, patterns in MALWARE_PROCESS_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, name_lower) or re.search(pattern, cmdline_lower):
                return {"matched": True, "type": family.lower(), "family": family}
                
    return {"matched": False}

def is_trusted_kernel_module(module_name: str) -> bool:
    """Checks if a kernel module is trusted."""
    trusted_modules = {
        'ntoskrnl.exe', 'hal.dll', 'ci.dll', 'fltmgr.sys', 'ndis.sys',
        'tcpip.sys', 'ntfs.sys', 'disk.sys', 'classpnp.sys', 'ksecdd.sys'
    }
    return module_name.lower() in trusted_modules

def is_trusted_callback(callback_name: str) -> bool:
    """Checks if a callback is trusted."""
    return False

TRUSTED_KERNEL_MODULES = [
    'ntoskrnl.exe', 'hal.dll', 'ci.dll', 'fltmgr.sys', 'ndis.sys',
    'tcpip.sys', 'ntfs.sys', 'disk.sys', 'classpnp.sys', 'ksecdd.sys'
]

TRUSTED_CALLBACK_TYPES = [
    'PsSetCreateProcessNotifyRoutine',
    'PsSetCreateThreadNotifyRoutine',
    'PsSetLoadImageNotifyRoutine',
    'CmRegisterCallback',
    'ObRegisterCallbacks'
]

TRUSTED_DRIVERS = [
    'ntoskrnl.exe', 'hal.dll', 'fltmgr.sys', 'ndis.sys', 'tcpip.sys'
]

SUSPICIOUS_POOL_TAGS = [
    'Thre', 'Proc', 'File', 'Key ', 'Mut ', 'Sem ', 'Even', 'Io  ',
    'Irp ', 'Mdl ', 'Ldr ', 'Gdi ', 'User', 'Cont', 'Ob  ', 'Alpc',
    'Token', 'Se  ' # These are normal but context matters, kept for now or refine
]


def is_defender_process(process_name: str, process_path: str = None) -> bool:
    """
    Checks if a process is part of Windows Defender.
    Implements fix for FP-004.
    """
    if not process_name:
        return False
    
    proc_lower = process_name.lower()
    
    for app, paths in DEFENDER_SERVICES.items():
        if app.lower() in proc_lower: # 'in' to handle service names vs exe names
            if not process_path:
                return True
            
            norm_path = process_path.lower().replace('/', '\\')
            for allowed_pattern in paths:
                if allowed_pattern.lower() in norm_path:
                    return True
                    
    return False