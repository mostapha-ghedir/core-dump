import os
import sys
import io
import json
import csv
import time
import socket
import psutil
import platform
import subprocess
import hashlib
from datetime import datetime
import ctypes
import base64
from typing import Callable, Tuple

from backend.forensics_engine.analyzer.schemas import AnalysisProgress

class AcquisitionAgent:
    """
    العميل المسؤول عن التقاط الأدلة من النظام الحي.
    """
    def __init__(self, progress_callback: Callable[[AnalysisProgress], None] = None):
        self.progress_callback = progress_callback
        self.output_dir = os.path.join(os.getcwd(), "dumps")
        os.makedirs(self.output_dir, exist_ok=True)

    def _update_progress(self, stage: str, percentage: int, message: str):
        if self.progress_callback:
            self.progress_callback(AnalysisProgress(stage=stage, percentage=percentage, message=message))

    def run_light_mode(self) -> dict:
        """
        الوضع الخفيف: يجمع بيانات حية ويحفظها كملف JSON متوافق مع MemoryAnalyzer.
        """
        self._update_progress("starting", 5, "Starting Light Acquisition (Live JSON)...")
        
        # جمع البيانات
        self._update_progress("collecting", 15, "Collecting process list...")
        processes = self._get_processes()
        
        self._update_progress("collecting", 20, "Collecting threads info...")
        threads = self._get_threads()

        self._update_progress("collecting", 25, "Collecting network connections...")
        network = self._get_network_connections()
        
        self._update_progress("collecting", 35, "Collecting loaded DLLs...")
        dlls = self._get_dlls(processes)

        self._update_progress("collecting", 45, "Collecting kernel drivers (modules)...")
        modules = self._get_drivers()

        self._update_progress("collecting", 55, "Collecting services...")
        services = self._get_services()

        self._update_progress("collecting", 65, "Collecting scheduled tasks...")
        scheduled_tasks = self._get_scheduled_tasks()

        self._update_progress("collecting", 70, "Collecting open file handles...")
        handles = self._get_handles(processes)

        self._update_progress("collecting", 80, "Collecting autorun entries from registry...")
        autoruns, registry_keys = self._get_registry_autoruns()
        
        self._update_progress("collecting", 85, "Collecting UserAssist & artifacts...")
        userassist = self._get_userassist()

        self._update_progress("collecting", 88, "Collecting ShimCache data...")
        shimcache = self._get_shimcache()

        # جمع البيانات الإضافية (5 أنواع جديدة)
        self._update_progress("collecting", 89, "Collecting Process Privileges...")
        process_privileges = self._get_process_privileges()

        self._update_progress("collecting", 90, "Collecting DNS Cache...")
        dns_cache = self._get_dns_cache()

        self._update_progress("collecting", 91, "Collecting ARP Cache...")
        arp_cache = self._get_arp_cache()

        self._update_progress("collecting", 92, "Collecting Prefetch files...")
        prefetch = self._get_prefetch_files()

        self._update_progress("collecting", 93, "Collecting Environment Variables...")
        env_vars = self._get_environment_variables()

        # تنسيق البيانات
        self._update_progress("formatting", 95, "Formatting data into analyzer-compatible JSON...")
        formatted_data = {
            "source_file": f"live_capture_{datetime.now():%Y%m%d_%H%M%S}.json",
            "metadata": {
                "image_date": datetime.now().isoformat(),
                "agent_version": "1.0.0",
                "acquisition_mode": "light"
            },
            "processes": processes,
            "threads": threads,
            "network_connections": network,
            "dlls": dlls,
            "drivers": modules, # Mapped from EnumDeviceDrivers
            "modules": modules, # Duplicate for compatibility
            "services": services,
            "scheduled_tasks": scheduled_tasks,
            "handles": handles,
            "autoruns": autoruns,
            "registry_keys": registry_keys, # Renamed from registry to match schema
            "userassist": userassist,
            "shimcache": shimcache,
            "process_privileges": process_privileges, # بيانات جديدة
            "dns_cache": dns_cache,                   # بيانات جديدة
            "arp_cache": arp_cache,                   # بيانات جديدة
            "prefetch": prefetch,                     # بيانات جديدة
            "environment_variables": env_vars,        # بيانات جديدة
            # Placeholder for heavy-only artifacts
            "psscan_results": [],
            "entropy_regions": [],
            "suspicious_strings": [],
            "vad_regions": [],
            "ssdt_entries": [],
            "idt": [],
            "gdt": [],
            "kernel_timers": [],
            "callbacks": [],
            "wmi_subscriptions": [],
            "netscan_sockets": [],
            "modscan": [],
            "filescan": [],
            "yarascan": [],
            "mbrscan": [],
            "mft": [],
            "crypto_materials": [],
            "timeline_events": []
        }

        # حفظ الملف
        filename = f"memory_lite_{datetime.now():%Y%m%d_%H%M%S}.json"
        file_path = os.path.join(self.output_dir, "json", filename)
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(formatted_data, f, indent=2)
        
        file_size = os.path.getsize(file_path)
        self._update_progress("completed", 100, f"Light acquisition complete. File saved to {file_path}")

        return {"status": "completed", "message": "Light acquisition successful", "file_path": file_path, "file_size": file_size}

    def run_heavy_mode(self) -> dict:
        """
        الوضع الثقيل: يقوم بعمل Dump كامل للذاكرة باستخدام أداة خارجية.
        """
        self._update_progress("starting", 5, "Starting Heavy Acquisition (Full RAW Dump)...")

        # 0. التحقق من Core Isolation (Memory Integrity)
        if self._is_core_isolation_enabled():
            msg = "فشل: ميزة Core Isolation مفعلة. يجب تعطيل Memory Integrity من إعدادات أمان Windows."
            self._update_progress("failed", 100, msg)
            return {"status": "failed", "message": msg}

        # 1. التحقق من صلاحيات المدير
        if not self._is_admin():
            self._update_progress("failed", 100, "Error: Administrator privileges are required for memory dumping.")
            return {"status": "failed", "message": "Administrator privileges required."}

        # 2. البحث عن أداة DumpIt
        tool_name = "DumpIt.exe"
        tool_path = os.path.join(os.getcwd(), "backend", "tools", tool_name)
        if not os.path.exists(tool_path):
            self._update_progress("failed", 100, f"Error: {tool_name} not found. Please place Magnet DumpIt in backend/tools/")
            return {"status": "failed", "message": f"{tool_name} not found."}

        # تنظيف الخدمات العالقة قبل البدء لتجنب خطأ 0xC0000035
        self._update_progress("cleaning", 15, "Cleaning up previous service entries...")
        self._cleanup_dumpit_service()

        # 3. تنفيذ الأداة
        filename = f"memory_heavy_{datetime.now():%Y%m%d_%H%M%S}.raw"
        file_path = os.path.join(self.output_dir, "raw", filename)
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        
        # Magnet DumpIt arguments:
        # /O <output_file> : تحديد مسار الإخراج
        # /Q               : الوضع الصامت (بدون تأكيد)
        command = [tool_path, "/O", file_path, "/Q"]
        self._update_progress("dumping", 20, f"Executing: {' '.join(command)}")

        output_log = []
        try:
            # استخدام errors='replace' لتجنب مشاكل الترميز في مخرجات الأداة
            # إضافة stdin='y' احتياطاً لبعض النسخ القديمة التي تطلب تأكيداً
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.PIPE, text=True, encoding='utf-8', errors='replace')
            
            # إرسال 'y' للموافقة في حال طلب الأداة ذلك
            try:
                if process.stdin:
                    process.stdin.write("y\n")
                    process.stdin.flush()
                    # إغلاق stdin مهم لإعلام العملية الفرعية بعدم وجود مدخلات أخرى
                    process.stdin.close()
            except (BrokenPipeError, OSError):
                # هذا الخطأ طبيعي إذا أغلقت الأداة مدخلاتها القياسية مبكراً
                pass

            for line in iter(process.stdout.readline, ''):
                line = line.strip()
                if line:
                    output_log.append(line)
                    self._update_progress("dumping", 40, line)
            process.wait()
            
            if process.returncode != 0:
                # تحليل السجلات لمعرفة سبب الخطأ
                full_log = " ".join(output_log)
                error_msg = f"Acquisition tool exited with code {process.returncode}"
                
                if "Failed to get memory geometry" in full_log:
                    error_msg = "فشل الوصول للذاكرة. السبب: ميزة Core Isolation / Memory Integrity مفعلة في Windows. يجب تعطيلها من إعدادات الأمان (Windows Security > Device Security) للمتابعة."
                elif "Driver" in full_log and "Failed" in full_log:
                    error_msg = "فشل تحميل التعريف (Driver). تأكد من إغلاق أي برامج حماية قد تمنع الأداة."
                elif "0xC0000035" in full_log:
                    error_msg = "فشل تحميل التعريف (Service Collision). خدمة DumpIt عالقة. تم محاولة التنظيف، لكن قد يتطلب الأمر إعادة تشغيل الجهاز (Restart) إذا استمرت المشكلة."
                
                raise Exception(error_msg)
                
        except Exception as e:
            self._update_progress("failed", 100, f"Memory dump failed: {str(e)}")
            return {"status": "failed", "message": str(e)}

        self._update_progress("dump_complete", 60, "Memory dump created successfully.")

        # 4. حساب الـ Hash
        self._update_progress("hashing", 70, "Calculating SHA256 hash...")
        file_hash = self._calculate_sha256(file_path)
        file_size = os.path.getsize(file_path)
        self._update_progress("completed", 100, f"Heavy acquisition complete. Hash: {file_hash[:10]}...")

        return {"status": "completed", "message": "Heavy acquisition successful", "file_path": file_path, "file_hash": file_hash, "file_size": file_size}

    def _is_admin(self) -> bool:
        if platform.system() != "Windows":
            return True # نفترض صلاحيات الجذر في الأنظمة الأخرى
        try:
            return os.getuid() == 0
        except AttributeError:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0

    def _cleanup_dumpit_service(self):
        """Clean up DumpIt service and temp files to prevent collision errors."""
        try:
            # 1. Kill any stuck DumpIt processes
            subprocess.run(["taskkill", "/F", "/IM", "DumpIt.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.5)

            # محاولة إيقاف وحذف الخدمة في حال بقيت من جلسة سابقة
            subprocess.run(["sc", "stop", "DumpIt"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["sc", "delete", "DumpIt"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(3) # الانتظار قليلاً ليقوم النظام بحذف الخدمة
            
            # محاولة حذف ملف التعريف المؤقت
            temp_driver = os.path.join(os.environ.get('TEMP', ''), 'DumpIt.sys')
            if os.path.exists(temp_driver):
                try:
                    os.remove(temp_driver)
                except OSError:
                    pass
        except Exception:
            pass

    def _is_core_isolation_enabled(self) -> bool:
        """Check if Windows Core Isolation (Memory Integrity) is enabled."""
        if platform.system() != "Windows":
            return False
        try:
            import winreg
            
            # قائمة بالمفاتيح التي تشير إلى تفعيل الحماية
            # (المسار، اسم القيمة، القيمة التي تعني "مفعل")
            checks = [
                (r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled", 1),
                (r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", 1),
                (r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "VirtualizationBasedSecurityStatus", 2)
            ]
            
            for path, value_name, expected_val in checks:
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ) as key:
                        value, _ = winreg.QueryValueEx(key, value_name)
                        if value == expected_val:
                            return True
                except OSError:
                    continue
            
            return False
        except Exception:
            return False

    def _calculate_sha256(self, file_path: str) -> str:
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def _get_services(self) -> list:
        """
        يجمع قائمة الخدمات (Services) من النظام باستخدام psutil.
        يعمل فقط على نظام Windows.
        """
        if platform.system() != "Windows":
            return []
        services = []
        for s in psutil.win_service_iter():
            try:
                info = s.as_dict()
                services.append({
                    "name": info.get("name"),
                    "display_name": info.get("display_name"),
                    "state": info.get("status"),
                    "pid": info.get("pid"),
                    "binary_path": info.get("binpath"),
                    "start_type": info.get("start_type"),
                    "account": info.get("username"),
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, FileNotFoundError, OSError):
                continue
        return services

    def _get_handles(self, processes: list) -> list:
        """
        يجمع المقابض (Handles) من نوع "ملف" المفتوحة بواسطة العمليات.
        """
        handles = []
        pid_set = {p['pid'] for p in processes}
        for pid in pid_set:
            try:
                proc = psutil.Process(pid)
                # psutil can only get file handles reliably in light mode
                open_files = proc.open_files()
                for i, f in enumerate(open_files):
                    handles.append({
                        "pid": pid,
                        "handle_id": f"0x{i}", # Placeholder
                        "type": "File",
                        "name": f.path,
                        "access_mask": "N/A", # .mode is not available on psutil's popenfile
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        return handles

    def _get_registry_autoruns(self) -> Tuple[list, list]:
        """
        يقرأ مفاتيح بدء التشغيل التلقائي (Autoruns) من سجل النظام (Registry).
        يعمل فقط على نظام Windows.
        """
        if platform.system() != "Windows":
            return [], []
        
        try:
            import winreg
        except ImportError:
            return [], []

        autoruns_list = []
        registry_list = []
        
        hive_map = { winreg.HKEY_LOCAL_MACHINE: "HKLM", winreg.HKEY_CURRENT_USER: "HKCU" }
        paths_to_scan = [
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ]

        for hive, path in paths_to_scan:
            try:
                with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
                    i = 0
                    while True:
                        try:
                            name, data, _ = winreg.EnumValue(key, i)
                            registry_list.append({"path": f"{hive_map.get(hive, 'HKEY_UNKNOWN')}\\{path}", "value_name": name, "value_data": data})
                            autoruns_list.append({"type": "Registry", "name": name, "path": data})
                            i += 1
                        except OSError:
                            break
            except FileNotFoundError:
                continue
            except Exception:
                continue
                
        return autoruns_list, registry_list

    def _get_drivers(self) -> list:
        """
        استخراج قائمة تعريفات النواة (Drivers/Modules) باستخدام Windows API (Psapi).
        """
        if platform.system() != "Windows": return []
        drivers = []
        try:
            # تعريف الثوابت وأنواع البيانات لـ ctypes
            ARRAY_SIZE = 1024
            LPVOID = ctypes.c_void_p
            DWORD = ctypes.c_ulong
            
            psapi = ctypes.windll.psapi
            
            # حجز مصفوفة لاستقبال عناوين التعريفات
            image_base = (LPVOID * ARRAY_SIZE)()
            cb_needed = DWORD()
            
            # استدعاء EnumDeviceDrivers
            if psapi.EnumDeviceDrivers(ctypes.byref(image_base), ctypes.sizeof(image_base), ctypes.byref(cb_needed)):
                count = int(cb_needed.value / ctypes.sizeof(LPVOID))
                for i in range(count):
                    base_addr = image_base[i]
                    if not base_addr: continue
                    
                    name_buffer = ctypes.create_unicode_buffer(256)
                    path_buffer = ctypes.create_unicode_buffer(256)
                    
                    # الحصول على الاسم والمسار
                    psapi.GetDeviceDriverBaseNameW(base_addr, name_buffer, ctypes.sizeof(name_buffer))
                    psapi.GetDeviceDriverFileNameW(base_addr, path_buffer, ctypes.sizeof(path_buffer))
                    
                    drivers.append({
                        "name": name_buffer.value,
                        "address": hex(base_addr),
                        "path": path_buffer.value,
                        "size": 0 # الحجم يتطلب استدعاءات إضافية معقدة
                    })
        except Exception:
            pass
        return drivers

    def _get_scheduled_tasks(self) -> list:
        """
        استخراج المهام المجدولة باستخدام أمر schtasks
        """
        if platform.system() != "Windows": return []
        tasks = []
        try:
            # تنفيذ الأمر وإخراج النتيجة بصيغة CSV لتسهيل التحليل
            # /FO CSV: صيغة CSV
            # /V: تفاصيل كاملة (Verbose)
            output = subprocess.check_output('schtasks /query /fo CSV /v', shell=True, encoding='utf-8', errors='ignore')
            
            f = io.StringIO(output)
            reader = csv.DictReader(f)
            for row in reader:
                tasks.append({
                    "task_name": row.get("TaskName", ""),
                    "path": row.get("TaskName", ""), 
                    "state": row.get("Status", ""),
                    "command": row.get("Task To Run", ""),
                    "trigger": row.get("Schedule Type", ""),
                    "author": row.get("Author", "")
                })
        except Exception:
            pass
        return tasks

    def _get_userassist(self) -> list:
        """
        استخراج UserAssist (تاريخ تشغيل البرامج) من السجل.
        يقوم بفك تشفير ROT13 لأسماء البرامج.
        """
        if platform.system() != "Windows": return []
        try:
            import winreg
            import codecs
        except ImportError:
            return []
            
        ua_list = []
        ua_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ua_path, 0, winreg.KEY_READ) as key:
                # UserAssist يحتوي على مفاتيح فرعية (GUIDs)
                i = 0
                while True:
                    try:
                        guid = winreg.EnumKey(key, i)
                        count_path = f"{ua_path}\\{guid}\\Count"
                        
                        try:
                            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, count_path, 0, winreg.KEY_READ) as subkey:
                                j = 0
                                while True:
                                    try:
                                        name, data, type_ = winreg.EnumValue(subkey, j)
                                        # أسماء UserAssist مشفرة بـ ROT13
                                        decoded_name = codecs.decode(name, 'rot_13')
                                        
                                        # نحتاج فقط للملفات التنفيذية والروابط
                                        if decoded_name and (decoded_name.lower().endswith('.exe') or decoded_name.lower().endswith('.lnk')):
                                            ua_list.append({
                                                "path": decoded_name,
                                                "count": 0, # البيانات الخام تحتاج تحليل معقد
                                                "last_run": None 
                                            })
                                        j += 1
                                    except OSError:
                                        break
                        except FileNotFoundError:
                            pass
                        i += 1
                    except OSError:
                        break
        except Exception:
            pass
            
        return ua_list

    def _get_shimcache(self) -> list:
        """
        Extracts ShimCache data from the registry.
        The data is returned as a raw base64 encoded string for later parsing.
        """
        if platform.system() != "Windows": return []
        try:
            import winreg
        except ImportError:
            return []
        
        shimcache_list = []
        # Path for both 32-bit and 64-bit systems
        shimcache_path = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"
        
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, shimcache_path, 0, winreg.KEY_READ) as key:
                # The data is in the 'AppCompatCache' value
                value, type_ = winreg.QueryValueEx(key, "AppCompatCache")
                
                if value and type_ == winreg.REG_BINARY:
                    # We won't parse it here, just encode it for the analyzer
                    encoded_data = base64.b64encode(value).decode('ascii')
                    shimcache_list.append({
                        "path": shimcache_path,
                        "raw_data_b64": encoded_data,
                        "last_write_time": None # Getting last write time of a key is complex from user-mode
                    })
        except FileNotFoundError:
            pass # Key might not exist
        except Exception:
            # Log the error if a logger is available
            pass
            
        return shimcache_list

    def _get_process_privileges(self) -> list:
        """
        Retrieves process privileges for the current process/user context.
        """
        if platform.system() != "Windows": return []
        privs = []
        try:
            # Use whoami to get current security privileges
            output = subprocess.check_output('whoami /priv /fo CSV', shell=True, encoding='utf-8', errors='ignore')
            f = io.StringIO(output)
            reader = csv.DictReader(f)
            for row in reader:
                privs.append({
                    "privilege": row.get("Privilege Name", ""),
                    "description": row.get("Description", ""),
                    "state": row.get("State", "")
                })
        except Exception:
            pass
        return privs

    def _get_dns_cache(self) -> list:
        """
        Retrieves the DNS resolver cache using ipconfig.
        """
        if platform.system() != "Windows": return []
        dns_cache = []
        try:
            output = subprocess.check_output('ipconfig /displaydns', shell=True, encoding='utf-8', errors='ignore')
            entry = {}
            for line in output.splitlines():
                line = line.strip()
                if not line:
                    if entry.get('record_name'):
                        dns_cache.append(entry)
                        entry = {}
                    continue
                
                if line.startswith("Record Name"):
                    entry['name'] = line.split(":", 1)[-1].strip()
                elif line.startswith("Record Type"):
                    entry['record_type'] = line.split(":", 1)[-1].strip()
                elif line.startswith("Time To Live"):
                    try:
                        entry['ttl'] = int(line.split(":", 1)[-1].strip())
                    except ValueError:
                        entry['ttl'] = 0
                elif line.startswith("A (Host) Record") or line.startswith("AAAA (Host) Record"):
                    entry['data'] = line.split(":", 1)[-1].strip()
            
            if entry.get('name'):
                dns_cache.append(entry)
        except Exception:
            pass
        return dns_cache

    def _get_arp_cache(self) -> list:
        """
        Retrieves the ARP cache table.
        """
        if platform.system() != "Windows": return []
        arp_cache = []
        try:
            output = subprocess.check_output('arp -a', shell=True, encoding='utf-8', errors='ignore')
            for line in output.splitlines():
                parts = line.split()
                # Basic check for ARP entry format: IP MAC Type
                if len(parts) == 3 and ('dynamic' in parts[2].lower() or 'static' in parts[2].lower()):
                    arp_cache.append({
                        "ip_address": parts[0],
                        "mac_address": parts[1],
                        "type": parts[2]
                    })
        except Exception:
            pass
        return arp_cache

    def _get_prefetch_files(self) -> list:
        """
        Lists files in the Windows Prefetch directory.
        """
        if platform.system() != "Windows": return []
        prefetch = []
        try:
            pf_path = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "Prefetch")
            if os.path.exists(pf_path):
                for f in os.listdir(pf_path):
                    if f.lower().endswith(".pf"):
                        prefetch.append(f)
        except Exception:
            pass
        return prefetch

    def _get_environment_variables(self) -> list:
        """
        Retrieves current environment variables.
        """
        return [{"key": k, "value": str(v)} for k, v in os.environ.items()]

    # --- دوال الوضع الخفيف المساعدة ---
    def _get_processes(self) -> list:
        procs = []
        # إضافة 'create_time' للحصول على وقت البدء
        for p in psutil.process_iter(['pid', 'ppid', 'name', 'cmdline', 'exe', 'create_time', 'username']):
            try:
                procs.append({
                    "pid": p.info['pid'],
                    "ppid": p.info['ppid'],
                    "name": p.info['name'],
                    "path": p.info['exe'],
                    "command_line": ' '.join(p.info['cmdline']) if p.info['cmdline'] else '',
                    "create_time": str(datetime.fromtimestamp(p.info['create_time'])) if p.info['create_time'] else None,
                    "owner": p.info['username']
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return procs

    def _get_threads(self) -> list:
        threads_list = []
        for p in psutil.process_iter(['pid', 'name']):
            try:
                # psutil threads: id, user_time, system_time
                for t in p.threads():
                    threads_list.append({
                        "pid": p.info['pid'],
                        "process_name": p.info['name'],
                        "tid": t.id,
                        "user_time": t.user_time,
                        "system_time": t.system_time,
                        "start_address": "0x0", # غير متاح في psutil
                        "state": "" 
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return threads_list

    def _get_network_connections(self) -> list:
        conns = []
        for c in psutil.net_connections(kind='inet'):
            if not c.raddr: # تخطي الاتصالات التي ليس لها عنوان بعيد
                continue
            conns.append({
                "pid": c.pid,
                "local_address": c.laddr.ip,
                "local_port": c.laddr.port,
                "remote_address": c.raddr.ip,
                "remote_port": c.raddr.port,
                "protocol": "TCP" if c.type == socket.SOCK_STREAM else "UDP",
                "state": c.status,
            })
        return conns

    def _get_dlls(self, processes: list) -> list:
        dlls = []
        pid_set = {p['pid'] for p in processes}
        for pid in pid_set:
            try:
                proc = psutil.Process(pid)
                maps = proc.memory_maps()
                for m in maps:
                    if m.path and m.path.lower().endswith('.dll'):
                        dlls.append({
                            "pid": pid,
                            "dll_name": os.path.basename(m.path),
                            "path": m.path,
                        })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return dlls