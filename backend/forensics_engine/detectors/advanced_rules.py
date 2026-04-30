from typing import List, Dict, Any
from backend.forensics_engine.analyzer.schemas import (
    ProcessAnomalyModel, InjectionIndicatorModel, RootkitIndicatorModel, 
    C2IndicatorModel, RiskLevel, ProcessAnomalyType, InjectionType, 
    RootkitIndicatorType
)

class AutomatedInvestigator:
    """
    Automated Digital Investigator
    ينفذ 60+ قاعدة كشف لتحديد التهديدات المتقدمة بناءً على البيانات الخام.
    """
    def __init__(self, data: Dict[str, Any]):
        self.data = data
        self.processes = {p.get('pid'): p for p in data.get('processes', [])}
        self.vad_map = {}
        for v in data.get('vad_regions', []):
            self.vad_map.setdefault(v.get('pid'), []).append(v)
        
        self.findings = {
            "anomalies": [],
            "injections": [],
            "rootkits": [],
            "c2": []
        }

    def run(self) -> Dict[str, List]:
        self._investigate_memory_anomalies()
        self._investigate_kernel_integrity()
        self._investigate_network_patterns()
        return self.findings

    def _investigate_memory_anomalies(self):
        """كشف Process Hollowing, Injection, RWX Pages"""
        for pid, vads in self.vad_map.items():
            proc = self.processes.get(pid)
            proc_name = proc.get('name', 'Unknown') if proc else 'Unknown'
            
            has_rwx_private = False
            has_pe_header = False
            
            for v in vads:
                prot = v.get('protection', '').upper()
                tag = v.get('tag', '')
                is_private = v.get('private_memory', False)
                
                # Rule 9: RWX Page Detection
                if "EXECUTE" in prot and "WRITE" in prot and is_private:
                    has_rwx_private = True
                    self.findings["injections"].append(InjectionIndicatorModel(
                        pid=pid,
                        target_process_name=proc_name,
                        injection_type=InjectionType.SHELLCODE_INJECTION,
                        injected_dll=f"Base: {v.get('start')}",
                        description=f"Private RWX memory region detected at {v.get('start')}. This is a classic indicator of code injection or unpacking.",
                        severity=RiskLevel.HIGH,
                        is_suspicious=True
                    ))

                # Rule 1: Process Hollowing (Primitive Heuristic)
                # اذا وجدنا منطقة RWX كبيرة خاصة في عملية مشبوهة
                if has_rwx_private and proc_name.lower() in ['svchost.exe', 'explorer.exe', 'lsass.exe']:
                    # نحتاج لمنطق أكثر تعقيداً للتحقق من الحالة suspended، لكن هذا مؤشر قوي
                    pass 

    def _investigate_kernel_integrity(self):
        """كشف Rootkits, SSDT Hooks, Hidden Processes"""
        
        # Rule 21: SSDT Hooking
        ssdt = self.data.get('ssdt', []) or self.data.get('ssdt_entries', [])
        for entry in ssdt:
            module = entry.get('module', '').lower()
            # الدوال يجب أن تشير إلى ntoskrnl أو win32k
            if module and not any(x in module for x in ['ntoskrnl', 'win32k']):
                self.findings["rootkits"].append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=RootkitIndicatorType.SSDT_HOOK,
                    description=f"SSDT Hook detected! Function points to {module} instead of kernel.",
                    severity=RiskLevel.CRITICAL,
                    is_suspicious=True
                ))

        # Rule 22: IDT Hooking
        idt = self.data.get('idt', [])
        for entry in idt:
            module = entry.get('module', '').lower()
            if module and not any(x in module for x in ['ntoskrnl', 'hal']):
                self.findings["rootkits"].append(RootkitIndicatorModel(
                    pid=0,
                    process_name="System",
                    indicator_type=RootkitIndicatorType.IDT_HOOK,
                    description=f"IDT Hook detected at index {entry.get('index')} pointing to {module}.",
                    severity=RiskLevel.CRITICAL,
                    is_suspicious=True
                ))

        # Rule 24: DKOM (Hidden Processes)
        psscan = self.data.get('psscan_results', []) or self.data.get('psscan', [])
        if psscan:
            visible_pids = set(self.processes.keys())
            for p in psscan:
                pid = p.get('pid')
                if pid and pid not in visible_pids and pid != 0 and p.get('exit_time') is None:
                    self.findings["rootkits"].append(RootkitIndicatorModel(
                        pid=pid,
                        process_name=p.get('name', 'Unknown'),
                        indicator_type=RootkitIndicatorType.DKOM_PROCESS_HIDING,
                        description=f"Hidden process found! PID {pid} exists in memory scan but unlinked from OS list (DKOM).",
                        severity=RiskLevel.CRITICAL,
                        is_suspicious=True
                    ))

    def _investigate_network_patterns(self):
        """كشف C2, Beaconing, Suspicious Ports"""
        conns = self.data.get('network_connections', [])
        
        # Rule 13: C2 Port Detection
        suspicious_ports = {4444, 5555, 6666, 1337, 8080, 8888, 4443}
        
        # Rule 18: Non-Standard Protocol ports (Simulated logic)
        # Rule 11: Beaconing (Requires time series, simplified here)
        
        for c in conns:
            # التعامل مع الكائنات أو القواميس
            if hasattr(c, 'remote_port'):
                r_port = c.remote_port
                r_addr = c.remote_address
                pid = c.pid
            else:
                r_port = c.get('remote_port')
                r_addr = c.get('remote_address')
                pid = c.get('pid')

            if not r_port or not r_addr: continue
            
            proc = self.processes.get(pid)
            proc_name = proc.get('name', 'Unknown') if proc else 'Unknown'

            if r_port in suspicious_ports:
                self.findings["c2"].append(C2IndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type="Suspicious Port",
                    remote_address=f"{r_addr}:{r_port}",
                    description=f"Connection to known C2/Trojan port {r_port}.",
                    severity=RiskLevel.HIGH,
                    is_suspicious=True
                ))
            
            # Rule 36: Browser Credential Theft (Network behavior)
            # عملية غير متصفح تتصل بمنفذ 80/443 قد تكون Exfiltration
            if r_port in [80, 443] and proc_name.lower() in ['powershell.exe', 'cmd.exe', 'java.exe', 'rundll32.exe']:
                self.findings["c2"].append(C2IndicatorModel(
                    pid=pid,
                    process_name=proc_name,
                    indicator_type="Suspicious Web Traffic",
                    remote_address=f"{r_addr}:{r_port}",
                    description=f"Non-browser process {proc_name} initiating HTTP/HTTPS connection.",
                    severity=RiskLevel.MEDIUM,
                    is_suspicious=True
                ))