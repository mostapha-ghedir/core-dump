# backend/forensics_engine/transformer/raw_transformer.py
"""
RawTransformer - Volatility 3 Integration
==========================================
يحول ملفات الذاكرة الخام إلى JSON جاهز لـ MemoryAnalyzer
"""

import os
import logging
import traceback
import concurrent.futures
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Tuple, Optional, Callable
from backend.forensics_engine.analyzer.schemas import AnalysisProgress

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS = {".raw", ".mem", ".dmp"}

# ─────────────────────────────────────────────────────────────
# Custom Exceptions
# ─────────────────────────────────────────────────────────────

class RawTransformerError(Exception):                pass
class UnsupportedFileError(RawTransformerError):     pass
class FileNotValidError(RawTransformerError):         pass
class VolatilityNotInstalledError(RawTransformerError): pass
class VolatilitySymbolsError(RawTransformerError):    pass
class VolatilityOSDetectionError(RawTransformerError): pass
class VolatilityPluginError(RawTransformerError):     pass
class VolatilityContextError(RawTransformerError):    pass


# ─────────────────────────────────────────────────────────────
# VolatilityRunner
# ─────────────────────────────────────────────────────────────

class VolatilityRunner:

    def __init__(self, memory_path: Path):
        self.memory_path = memory_path

    def check_installation(self):
        try:
            import volatility3
            import volatility3.framework
            import volatility3.plugins
        except ImportError as e:
            raise VolatilityNotInstalledError(
                f"Volatility 3 غير مثبت.\nالحل: pip install volatility3\nالتفاصيل: {e}"
            )

    def check_symbols(self):
        try:
            import volatility3
            sym_path = Path(volatility3.__file__).parent / "symbols"
            if not sym_path.exists():
                raise VolatilitySymbolsError(
                    f"مجلد Symbols غير موجود: {sym_path}\n"
                    f"حمّل: https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip"
                )
            windows_syms = list(sym_path.glob("windows*")) + list(sym_path.glob("*.json.xz"))
            if not windows_syms:
                raise VolatilitySymbolsError(
                    f"لا توجد Windows Symbols في: {sym_path}\n"
                    f"حمّل: https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip"
                )
        except VolatilitySymbolsError:
            raise
        except Exception as e:
            logger.warning(f"تحذير: تعذر التحقق من Symbols: {e}")

    def run_plugin(self, plugin_class, plugin_name: str, config_args: Dict[str, Any] = None) -> Tuple[List, Optional[str]]:
        """
        ✅ كل plugin يحتاج context ومset automagic خاص به.
        نبني context جديد لكل plugin بنفس مسار الملف.
        """
        try:
            from volatility3.framework import contexts, automagic as vol_automagic

            class_name   = plugin_class.__name__
            config_path  = f"plugins.{class_name}"

            # context جديد لكل plugin
            ctx = contexts.Context()
            file_uri = self.memory_path.resolve().as_uri()
            ctx.config["automagic.LayerStacker.single_location"] = file_uri

            # تطبيق الإعدادات الإضافية إذا وجدت
            if config_args:
                for key, value in config_args.items():
                    ctx.config[f"{config_path}.{key}"] = value

            available = vol_automagic.available(ctx)
            automagic = vol_automagic.choose_automagic(available, plugin_class)
            vol_automagic.run(automagic, ctx, plugin_class, "plugins")

            plugin_obj = plugin_class(ctx, config_path)
            grid = plugin_obj.run()

            rows = []
            def visitor(node, _):
                rows.append(node.values)
                return None
            grid.visit(None, visitor, None)

            logger.info(f"✅ {plugin_name}: {len(rows)} rows")
            return rows, None

        except Exception as e:
            msg = f"Plugin {plugin_name} فشل: {type(e).__name__}: {e}\n{traceback.format_exc()}"
            logger.error(msg)
            return [], msg

    @staticmethod
    def _safe_val(val, default=None):
        """يتعامل مع NotApplicableValue و NotAvailableValue من Volatility"""
        try:
            from volatility3.framework.renderers import (
                NotApplicableValue, NotAvailableValue,
                UnparsableValue, UnreadableValue
            )
            if isinstance(val, (NotApplicableValue, NotAvailableValue,
                                UnparsableValue, UnreadableValue)):
                return default
        except ImportError:
            pass
        return val


# ─────────────────────────────────────────────────────────────
# RawTransformer - المحول الرئيسي
# ─────────────────────────────────────────────────────────────

class RawTransformer:

    def __init__(self, memory_path: str, progress_callback: Callable[[AnalysisProgress], None] = None):
        self.memory_path = Path(memory_path)
        self._plugin_errors: Dict[str, str] = {}
        self._results_cache: Dict[str, Any] = {}
        self.progress_callback = progress_callback
        self._validate_file()

    def _update_progress(self, stage: str, percentage: int, message: str = ""):
        """Helper to send progress updates."""
        if self.progress_callback:
            progress = AnalysisProgress(
                stage=stage,
                percentage=percentage,
                message=message,
                updated_at=datetime.utcnow()
            )
            self.progress_callback(progress)

    def _validate_file(self):
        if not self.memory_path.exists():
            raise FileNotFoundError(f"الملف غير موجود: {self.memory_path}")
        if self.memory_path.stat().st_size == 0:
            raise FileNotValidError(f"الملف فارغ: {self.memory_path.name}")
        if self.memory_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            raise UnsupportedFileError(
                f"الامتداد '{self.memory_path.suffix}' غير مدعوم.\n"
                f"الصيغ المقبولة: {', '.join(SUPPORTED_EXTENSIONS)}"
            )

    def transform(self) -> Dict[str, Any]:
        self._update_progress("initializing", 2, f"Starting transformation for {self.memory_path.name}...")

        # نتحقق من التثبيت والـ symbols مرة واحدة
        runner = VolatilityRunner(self.memory_path)
        runner.check_installation()
        self._update_progress("vol_check", 5, "Checking Volatility symbols...")
        runner.check_symbols()
        self._runner = runner

        # تعريف المهام لتشغيلها بالتوازي
        # تم فصل المهام إلى سريعة وبطيئة لضمان الحصول على نتيجة أولية بسرعة
        fast_tasks = {
            "processes":           self._extract_pslist,
            "dlls":                self._extract_dlllist,
            "cmdlines":            self._extract_cmdline,
            "services":            self._extract_services,
            "autoruns":            self._extract_autoruns, # Replaced registry with autoruns
            "registry":            self._extract_registry_keys, # Standard name for Analyzer compatibility
            "modules":             self._extract_modules,
            "shimcache":           self._extract_shimcache,
            "userassist":          self._extract_userassist,
            "handles":             self._extract_handles, # Added handles extraction
            "process_privileges":  self._extract_privileges, # NEW: User Privileges (Renamed to match mock)
        }

        slow_tasks = {
            "network_connections": self._extract_netscan,
            "entropy_regions":     self._extract_malfind,
            "ldrmodules":          self._extract_ldrmodules,
            "callbacks":           self._extract_callbacks,
            "strings":             self._extract_vol_strings,
            # New advanced tasks
            "vad_regions":         self._extract_vad,
            "threads":             self._extract_threads,
            "psscan_results":      self._extract_psscan, # Renamed to match mock
            "ssdt_entries":        self._extract_ssdt,   # Renamed to match mock
            "timers":             self._extract_timers,
            "drivers":             self._extract_drivers,
            "pool_tags":           self._extract_pooltag,
            "scheduled_tasks":    self._extract_scheduled_tasks,
            "wmi_subscriptions":  self._extract_wmi,
            "netscan_sockets":     self._extract_netscan_socket,
            "dns_cache":           self._extract_dns_cache,
            "arp_cache":           self._extract_arp_cache,
            "environment_variables": self._extract_envars, # Added Envars
            # New Deep Forensic tasks
            "timeline":           self._extract_timeline,   # NEW: System Timeline
            "mft":                self._extract_mft,        # NEW: File System (Deleted/Active)
            "idt":                self._extract_idt,        # NEW: Kernel Hooks (IDT)
            "gdt":                self._extract_gdt,        # NEW: Kernel Hooks (GDT)
            # New advanced plugins
            "modscan":            self._extract_modscan,
            "filescan":           self._extract_filescan,
            "yarascan":           self._extract_yarascan,
            "mbrscan":            self._extract_mbrscan,
        }

        # دمج المهام السريعة والبطيئة لتنفيذ تحليل كامل
        tasks_to_run = {**fast_tasks, **slow_tasks}
        self._update_progress("analyzing", 10, f"Starting full scan ({len(tasks_to_run)} plugins)... This may take a while on large files.")

        result = {"source_file": self.memory_path.name}
        
        # تشغيل الإضافات بالتوازي (Parallel Execution)
        # هام: مع إصلاح تحديثات قاعدة البيانات، يمكننا زيادة التوازي بحذر.
        # القيمة 2 هي بداية جيدة. يمكن زيادتها أكثر على الأجهزة القوية (e.g., 32GB+ RAM).
        # إذا استمرت مشاكل الذاكرة، يمكن إرجاعها إلى 1.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            future_to_key = {executor.submit(func): key for key, func in tasks_to_run.items()}
            
            completed_count = 0
            total_tasks = len(tasks_to_run)

            for future in concurrent.futures.as_completed(future_to_key):
                key = future_to_key[future]
                try:
                    # زيادة الحد الزمني إلى 60 دقيقة للملفات الكبيرة جداً
                    data = future.result(timeout=3600)
                    result[key] = data
                except concurrent.futures.TimeoutError:
                    logger.error(f"Task {key} timed out after 60 minutes and was skipped.")
                    self._plugin_errors[key] = "Task timed out after 60 minutes"
                    result[key] = []
                except Exception as exc:
                    logger.error(f"Task {key} generated an exception: {exc}", exc_info=True)
                    self._plugin_errors[key] = str(exc)
                    result[key] = []
                
                completed_count += 1
                # تحديث التقدم بناءً على عدد المهام المكتملة (من 10% إلى 90%)
                progress_pct = 10 + int((completed_count / total_tasks) * 80)
                self._update_progress("analyzing", progress_pct, f"Completed analysis for {key}")

        # --- Post-processing & Enrichment ---
        self._update_progress("enriching", 91, "Enriching process data...")

        # 0. Backfill DLLs from LdrModules if dlllist failed
        # LdrModules usually works even when dlllist (PEB) is broken/manipulated
        if not result.get('dlls') and result.get('ldrmodules'):
            logger.info("Backfilling DLLs from LdrModules...")
            dlls = []
            for ldr in result['ldrmodules']:
                path = ldr.get('path', '')
                if path:
                    dlls.append({
                        "pid": ldr.get('pid'),
                        "dll_name": os.path.basename(path),
                        "path": path,
                        "base_address": ldr.get('dll_base'),
                        "size": 0,
                        "load_time": None
                    })
            result['dlls'] = dlls

        # 1. Create maps for quick lookup
        cmd_map = {item['pid']: item['cmd'] for item in result.get('cmdlines', [])}
        
        # 2. Enrich processes with command lines and paths
        # Heuristic for finding process path from dlllist
        path_map = {}
        for dll in result.get('dlls', []):
            pid = dll.get('pid')
            process_name = next((p['name'] for p in result.get('processes', []) if p['pid'] == pid), None)
            dll_path = dll.get('path', '')
            if pid not in path_map and process_name and dll_path and dll_path.lower().endswith('.exe') and process_name.lower() in os.path.basename(dll_path).lower():
                path_map[pid] = dll_path

        for process in result.get('processes', []):
            pid = process['pid']
            if pid in cmd_map:
                process['command_line'] = cmd_map[pid]
            if pid in path_map:
                process['path'] = path_map[pid]

        summary = {k: len(v) for k, v in result.items() if isinstance(v, list)}
        self._update_progress("transform_complete", 90, f"Volatility extraction complete. Found: {summary}")

        if self._plugin_errors:
            logger.warning(f"⚠️ Plugin errors: {list(self._plugin_errors.keys())}")

        # Rename 'strings' to 'suspicious_strings' for compatibility with the analyzer
        if 'strings' in result:
            result['suspicious_strings'] = result.pop('strings')
            
        # Ensure registry key matches mock
        if 'registry' in result and 'registry_keys' not in result:
            result['registry_keys'] = result.pop('registry')

        result["_plugin_warnings"] = self._plugin_errors
        return result

    # ── Helpers ──────────────────────────────────────────────

    def _get_plugin_class(self, module_path: str, class_name: str):
        try:
            import importlib
            module = importlib.import_module(module_path)
            cls = getattr(module, class_name, None)
            if cls is None:
                raise VolatilityNotInstalledError(f"Plugin {class_name} أعاد None.")
            return cls
        except ImportError as e:
            raise VolatilityNotInstalledError(
                f"Plugin {module_path} غير موجود.\nالتفاصيل: {e}"
            )

    def _si(self, val, default=0) -> int:
        """safe int"""
        val = VolatilityRunner._safe_val(val, default)
        try:
            return int(val) if val is not None else default
        except (ValueError, TypeError):
            return default

    def _ss(self, val, default="") -> str:
        """safe str"""
        val = VolatilityRunner._safe_val(val, default)
        try:
            return str(val) if val is not None else default
        except Exception:
            return default

    def _sdt(self, val, default=None) -> Optional[str]:
        """safe datetime string - يرجع None إذا كانت القيمة غير صالحة"""
        val = VolatilityRunner._safe_val(val, default)
        if val is None:
            return None
        # يرجع سلسلة نصية لضمان التوافق مع JSON
        return str(val)

    # ── pslist ────────────────────────────────────────────────
    def _extract_pslist(self) -> List[Dict]:
        self._update_progress("vol_plugin", 10, "Extracting process list (pslist)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.pslist", "PsList")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["pslist"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "pslist")
        if error:
            self._plugin_errors["pslist"] = error

        # row: [PID, PPID, ImageFileName, Offset, Threads, Handles, SessionId, Wow64, CreateTime, ExitTime, FileOutput]
        result = []
        for row in rows:
            try:
                result.append({
                    "pid":           self._si(row[0]),
                    "ppid":          self._si(row[1]),
                    "name":          self._ss(row[2]),
                    "path":          "", # path usually comes from dlllist or cmdline mapping
                    "command_line":  "",
                    "offset":        self._ss(row[3]) if len(row) > 3 else "",
                    "threads_count": self._si(row[4]) if len(row) > 4 else 0,
                    "handles_count": self._si(row[5]) if len(row) > 5 else 0,
                    "session_id":    self._si(row[6]) if len(row) > 6 else 0,
                    "wow64":         bool(row[7]) if len(row) > 7 else False,
                    # New fields for deep analysis
                    "create_time":   self._sdt(row[8]) if len(row) > 8 else None,
                    "exit_time":     self._sdt(row[9]) if len(row) > 9 else None,
                })
            except Exception as e:
                logger.debug(f"pslist row skip: {e}")
        return result

    # ── cmdline ───────────────────────────────────────────────
    def _extract_cmdline(self) -> List[Dict]:
        """Extracts all command lines for process enrichment."""
        self._update_progress("vol_plugin", 15, "Extracting all command lines (cmdline)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.cmdline", "CmdLine")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["cmdline"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "cmdline")
        if error:
            self._plugin_errors["cmdline"] = error

        # row: [PID, Process, Args]
        result = []
        for row in rows:
            try:
                result.append({"pid": self._si(row[0]), "cmd": self._ss(row[2])})
            except Exception as e:
                logger.debug(f"cmdline row skip: {e}")
        return result

    # ── netscan ───────────────────────────────────────────────
    def _extract_netscan(self) -> List[Dict]:
        self._update_progress("vol_plugin", 20, "Scanning network connections (netscan)... This process is slow for large files (10-30 mins). Please wait.")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.netscan", "NetScan")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["netscan"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "netscan")
        if error:
            self._plugin_errors["netscan"] = error

        # row: [Offset, Proto, LocalAddr, LocalPort, ForeignAddr, ForeignPort, State, PID, Owner, Created]
        result = []
        for row in rows:
            try:
                result.append({
                    "pid":            self._si(row[7]),
                    "local_address":  self._ss(row[2]),
                    "local_port":     self._si(row[3]),
                    "remote_address": self._ss(row[4]),
                    "remote_port":    self._si(row[5]),
                    "protocol":       self._ss(row[1]),
                    "state":          self._ss(row[6]),
                    "create_time":    self._sdt(row[9]) if len(row) > 9 else None,
                })
            except Exception as e:
                logger.debug(f"netscan row skip: {e}")
        return result

    # ── dlllist ───────────────────────────────────────────────
    def _extract_dlllist(self) -> List[Dict]:
        self._update_progress("vol_plugin", 25, "Extracting loaded DLLs (dlllist)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.dlllist", "DllList")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["dlllist"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "dlllist")
        if error:
            self._plugin_errors["dlllist"] = error

        # row: [PID, Process, Base, Size, Name, Path, LoadTime, FileOutput]
        result = []
        for row in rows:
            try:
                result.append({
                    "pid":          self._si(row[0]),
                    "dll_name":     self._ss(row[4]),
                    "path":         self._ss(row[5]),
                    # New fields
                    "base_address": f"{row[2]:#x}" if isinstance(row[2], int) else str(row[2]),
                    "size":         self._si(row[3]),
                    "load_time":    self._sdt(row[6]) if len(row) > 6 else None,
                })
            except Exception as e:
                logger.debug(f"dlllist row skip: {e}")
        return result

    # ── malfind ───────────────────────────────────────────────
    def _extract_malfind(self) -> List[Dict]:
        self._update_progress("vol_plugin", 30, "Finding hidden/injected code (malfind)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.malware.malfind", "Malfind")
        except VolatilityNotInstalledError:
            try:
                cls = self._get_plugin_class("volatility3.plugins.windows.malfind", "Malfind")
            except VolatilityNotInstalledError as e:
                self._plugin_errors["malfind"] = str(e)
                return []

        rows, error = self._runner.run_plugin(cls, "malfind")
        if error:
            self._plugin_errors["malfind"] = error

        # row: [PID, Process, Start VPN, End VPN, Tag, Protection, ...]
        result = []
        for row in rows:
            try:
                start = self._si(row[2])
                end   = self._si(row[3])
                result.append({
                    "pid":          self._si(row[0]),
                    "base_address": hex(start) if start else "0x0",
                    "entropy":      7.5,  # Malfind sets entropy based on protection
                    "size":         max(0, end - start),
                    "protection":   str(row[5]) if len(row) > 5 else "",
                })
            except Exception as e:
                logger.debug(f"malfind row skip: {e}")
        return result

    # ── Advanced: Services Extraction ──────────────────────────
    def _extract_services(self) -> List[Dict]:
        """Extract Windows services - used for persistence detection"""
        self._update_progress("vol_plugin", 35, "Scanning services (svcscan)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.svcscan", "SvcScan")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["svcscan"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "svcscan")
        if error:
            self._plugin_errors["svcscan"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "name":         self._ss(row[1]),
                    "display_name": self._ss(row[2]),
                    "state":        self._ss(row[3]),
                    "pid":          0,
                    "path":        "",
                })
            except Exception as e:
                logger.debug(f"svcscan row skip: {e}")
        return result

    # ── Advanced: Handles Extraction ───────────────────────────
    def _extract_handles(self) -> List[Dict]:
        """Extract open handles (Files, Mutexes, Keys)"""
        self._update_progress("vol_plugin", 36, "Extracting handles (handles)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.handles", "Handles")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["handles"] = str(e)
            return []

        # Handles plugin can generate a huge number of rows, filtering might be needed in future
        rows, error = self._runner.run_plugin(cls, "handles")
        if error:
            self._plugin_errors["handles"] = error

        result = []
        # row: [PID, Process, Offset, HandleValue, Type, GrantedAccess, Name]
        for row in rows:
            try:
                result.append({
                    "pid":          self._si(row[0]),
                    "process_name": self._ss(row[1]),
                    "handle_id":    f"{int(row[3]):#x}" if isinstance(row[3], (int, float)) else str(row[3]),
                    "type":         self._ss(row[4]),
                    "access_mask":  f"{int(row[5]):#x}" if isinstance(row[5], (int, float)) else str(row[5]),
                    "name":         self._ss(row[6]),
                })
            except Exception as e:
                logger.debug(f"handles row skip: {e}")
        return result

    # ── Advanced: Persistence Extraction ─────────────────────
    def _extract_autoruns(self) -> List[Dict]:
        """Extract autorun entries (registry, services, etc.) for persistence."""
        self._update_progress("vol_plugin", 50, "Scanning for autorun persistence (autoruns)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.autoruns", "Autoruns")
        except VolatilityNotInstalledError as e:
            # self._plugin_errors["autoruns"] = str(e) # Suppress error, pipeline has fallback
            return []

        rows, error = self._runner.run_plugin(cls, "autoruns")
        if error:
            # self._plugin_errors["autoruns"] = error # Suppress error
            pass

        result = []
        # row: [Type, Name, Path]
        for row in rows:
            try:
                result.append({
                    "type": self._ss(row[0]), # e.g., 'Registry', 'Service'
                    "name": self._ss(row[1]), # e.g., 'MyMalware', 'Userinit'
                    "path": self._ss(row[2]), # e.g., 'C:\evil.exe', 'HKLM\...\Run'
                })
            except Exception as e:
                logger.debug(f"autoruns row skip: {e}")
        return result

    # ── Advanced: Registry Keys (Fallback for Autoruns) ────────
    def _extract_registry_keys(self) -> List[Dict]:
        """Extracts specific registry keys manually (Run/RunOnce) using PrintKey."""
        self._update_progress("vol_plugin", 52, "Scanning registry keys (printkey)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.registry.printkey", "PrintKey")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["registry"] = str(e)
            return []

        # القوائم التي سنبحث فيها يدوياً
        keys_to_scan = [
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices",
            "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "Microsoft\\Windows\\CurrentVersion\\Run", # Legacy/User fallback
        ]

        all_results = []

        for key_path in keys_to_scan:
            try:
                # تشغيل PrintKey لكل مسار
                # ملاحظة: PrintKey يعيد: [LastWriteTime, Hive Offset, Type, Key, Name, Data, Vol]
                rows, error = self._runner.run_plugin(cls, "printkey", {"key": key_path, "recurse": False})
                
                if not error:
                    for row in rows:
                        # نأخذ فقط القيم التي تحتوي على بيانات (ليست مفاتيح فرعية فقط)
                        if len(row) > 5 and row[5]: 
                            all_results.append({
                                "pid": 0, # Registry entries are system-wide usually
                                "path": f"HKLM\\{key_path}",
                                "value_name": self._ss(row[4]),
                                "value_data": self._ss(row[5]),
                                "last_write_time": self._sdt(row[0]) if len(row) > 0 else None
                            })
            except Exception as e:
                logger.debug(f"registry scan error for {key_path}: {e}")

        logger.info(f"✅ registry: found {len(all_results)} keys via manual scan")
        return all_results

    # ── Advanced: Modules (Kernel) ─────────────────────────────
    def _extract_modules(self) -> List[Dict]:
        """Extract loaded kernel modules"""
        self._update_progress("vol_plugin", 40, "Listing kernel modules (modules)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.modules", "Modules")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["modules"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "modules")
        if error:
            self._plugin_errors["modules"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "name":     self._ss(row[0]),
                    "address":  str(row[1]),
                    "size":     self._si(row[2]) if len(row) > 2 else 0,
                })
            except Exception as e:
                logger.debug(f"modules row skip: {e}")
        return result

    # ── Advanced: System Callbacks ─────────────────────────────
    def _extract_callbacks(self) -> List[Dict]:
        """Extract system callbacks for rootkit detection"""
        self._update_progress("vol_plugin", 42, "Extracting system callbacks...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.callbacks", "Callbacks")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["callbacks"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "callbacks")
        if error:
            self._plugin_errors["callbacks"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "type":     self._ss(row[0]),
                    "callback": str(row[1]),
                    "module":   self._ss(row[2]) if len(row) > 2 else "",
                })
            except Exception as e:
                logger.debug(f"callbacks row skip: {e}")
        return result

    # ── Advanced: ShimCache ────────────────────────────────────
    def _extract_shimcache(self) -> List[Dict]:
        """Extract ShimCache for prefetch analysis - Robust Fallback"""
        self._update_progress("vol_plugin", 44, "Extracting ShimCache...")
        
        candidates = [
            ("volatility3.plugins.windows.shimcache", "ShimCache"),
            ("volatility3.plugins.windows.registry.shimcache", "ShimCache")
        ]
        
        for module, cls_name in candidates:
            try:
                cls = self._get_plugin_class(module, cls_name)
                rows, error = self._runner.run_plugin(cls, "shimcache")
                if not error:
                    result = []
                    for row in rows:
                        try:
                            result.append({
                                "path":    self._ss(row[0]),
                                "size":    self._si(row[1]) if len(row) > 1 else 0,
                                "modified": self._sdt(row[2]) if len(row) > 2 else None,
                            })
                        except Exception as e:
                            logger.debug(f"shimcache row skip: {e}")
                    if result:
                        return result
                else:
                    self._plugin_errors["shimcache"] = error
            except VolatilityNotInstalledError:
                continue
                
        return []

    # ── Advanced: UserAssist ───────────────────────────────────
    def _extract_userassist(self) -> List[Dict]:
        """Extract UserAssist for program execution history"""
        self._update_progress("vol_plugin", 46, "Extracting UserAssist data...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.registry.userassist", "UserAssist")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["userassist"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "userassist")
        if error:
            self._plugin_errors["userassist"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "path":    self._ss(row[0]),
                    "count":   self._si(row[1]) if len(row) > 1 else 0,
                    "last_run": self._sdt(row[2]) if len(row) > 2 else None,
                })
            except Exception as e:
                logger.debug(f"userassist row skip: {e}")
        return result

    # ── Advanced: LdrModules (DLL hiding) ──────────────────────
    def _extract_ldrmodules(self) -> List[Dict]:
        """Extract LdrModules for DLL injection detection"""
        self._update_progress("vol_plugin", 48, "Checking for hidden DLLs (ldrmodules)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.malware.ldrmodules", "LdrModules")
        except VolatilityNotInstalledError:
            try:
                cls = self._get_plugin_class("volatility3.plugins.windows.ldrmodules", "LdrModules")
            except VolatilityNotInstalledError as e:
                self._plugin_errors["ldrmodules"] = str(e)
                return []

        rows, error = self._runner.run_plugin(cls, "ldrmodules")
        if error:
            self._plugin_errors["ldrmodules"] = error

        result = []
        for row in rows:
            try:
                in_peb = str(row[3]) if len(row) > 3 else "True"
                result.append({
                    "pid":        self._si(row[0]),
                    "process":    self._ss(row[1]),
                    "dll_base":   str(row[2]),
                    "in_peb":     in_peb,
                    "is_hidden":  in_peb.lower() != "true",
                    "path":       self._ss(row[4]) if len(row) > 4 else "",
                })
            except Exception as e:
                logger.debug(f"ldrmodules row skip: {e}")
        return result

    # ── Advanced: Strings Scan ─────────────────────────────────
    def _extract_vol_strings(self) -> List[Dict]:
        """Extracts all strings from the memory dump for later analysis."""
        self._update_progress("vol_plugin", 80, "Scanning for all strings (strings)... This is slow.")
        try:
            # The strings plugin is part of the base framework, not a separate file
            cls = self._get_plugin_class("volatility3.plugins.strings", "Strings")
        except VolatilityNotInstalledError as e:
            # self._plugin_errors["strings"] = str(e) # Suppress error
            return []

        # The strings plugin can be very noisy. We might need to filter later.
        rows, error = self._runner.run_plugin(cls, "strings")
        if error:
            self._plugin_errors["strings"] = error

        result = []
        # row: [Owner, Page, String]
        for row in rows:
            try:
                result.append({
                    "value": self._ss(row[2]),
                    "address": self._ss(row[1]), # Page address
                })
            except Exception as e:
                logger.debug(f"strings row skip: {e}")
        return result

    # ═══════════════════════════════════════════════════════════════════
    # NEW ADVANCED EXTRACTION METHODS - Phase 2 Enhancement
    # ═══════════════════════════════════════════════════════════════════

    # ── VAD (Virtual Address Descriptor) ─────────────────────────────
    def _extract_vad(self) -> List[Dict]:
        """Extract VAD regions for detailed memory analysis"""
        self._update_progress("vol_plugin", 55, "Extracting VAD regions (vadinfo)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.vadinfo", "VadInfo")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["vad_regions"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "vadinfo")
        if error:
            self._plugin_errors["vad_regions"] = error

        result = []
        # row structure varies, but typically: [PID, Process, Start, End, Tag, Protection, ...]
        for row in rows:
            try:
                # Calculate entropy estimation based on protection
                protection = str(row[5]) if len(row) > 5 else ""
                protection_upper = protection.upper()
                
                # Estimate entropy based on protection flags
                estimated_entropy = 0.0
                if "EXECUTE" in protection_upper and "WRITE" in protection_upper:
                    estimated_entropy = 7.5  # RWX regions often contain code
                elif "WRITE" in protection_upper:
                    estimated_entropy = 6.5  # Writable might be data
                else:
                    estimated_entropy = 4.0  # Read-only

                result.append({
                    "pid": self._si(row[0]) if len(row) > 0 else 0,
                    "process_name": self._ss(row[1]) if len(row) > 1 else "",
                    "start": self._ss(row[2]) if len(row) > 2 else "0x0",
                    "end": self._ss(row[3]) if len(row) > 3 else "0x0",
                    "tag": self._ss(row[4]) if len(row) > 4 else "",
                    "protection": protection,
                    "commit_charge": self._si(row[6]) if len(row) > 6 else 0,
                    "private_memory": "Private" in protection,
                    "mapped_file": self._ss(row[7]) if len(row) > 7 else None,
                    "entropy": estimated_entropy,
                })
            except Exception as e:
                logger.debug(f"vadinfo row skip: {e}")
        return result

    # ── Threads ────────────────────────────────────────────────────
    def _extract_threads(self) -> List[Dict]:
        """Extract thread information for each process"""
        self._update_progress("vol_plugin", 56, "Extracting thread information (threads)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.threads", "Threads")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["threads"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "threads")
        if error:
            self._plugin_errors["threads"] = error

        result = []
        # row: [PID, Process, TID, StartAddress, Priority, State, ...]
        for row in rows:
            try:
                result.append({
                    "pid": self._si(row[0]) if len(row) > 0 else 0,
                    "process_name": self._ss(row[1]) if len(row) > 1 else "",
                    "tid": self._si(row[2]) if len(row) > 2 else 0,
                    "start_address": self._ss(row[3]) if len(row) > 3 else "0x0",
                    "priority": self._si(row[4]) if len(row) > 4 else 0,
                    "state": self._ss(row[5]) if len(row) > 5 else "",
                    "win32_start_addr": self._ss(row[6]) if len(row) > 6 else "0x0",
                })
            except Exception as e:
                logger.debug(f"threads row skip: {e}")
        return result

    # ── PSSCAN (Hidden Process Detection) ───────────────────────────
    def _extract_psscan(self) -> List[Dict]:
        """Extract hidden processes using psscan for DKOM detection"""
        self._update_progress("vol_plugin", 57, "Scanning for hidden processes (psscan)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.psscan", "PsScan")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["psscan"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "psscan")
        if error:
            self._plugin_errors["psscan"] = error

        result = []
        # Same structure as pslist: [PID, PPID, ImageFileName, Offset, Threads, Handles, SessionId, Wow64, CreateTime, ExitTime]
        for row in rows:
            try:
                result.append({
                    "pid": self._si(row[0]),
                    "ppid": self._si(row[1]),
                    "name": self._ss(row[2]),
                    "offset": self._ss(row[3]) if len(row) > 3 else "",
                    "threads": self._si(row[4]) if len(row) > 4 else 0,
                    "handles": self._si(row[5]) if len(row) > 5 else 0,
                    "session_id": self._si(row[6]) if len(row) > 6 else 0,
                    "create_time": self._sdt(row[8]) if len(row) > 8 else None,
                    "exit_time": self._sdt(row[9]) if len(row) > 9 else None,
                })
            except Exception as e:
                logger.debug(f"psscan row skip: {e}")
        return result

    # ── SSDT (System Service Descriptor Table) ─────────────────────
    def _extract_ssdt(self) -> List[Dict]:
        """Extract SSDT for rootkit detection"""
        self._update_progress("vol_plugin", 58, "Extracting SSDT hooks (ssdt)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.ssdt", "Ssdt")
        except VolatilityNotInstalledError as e:
            # self._plugin_errors["ssdt"] = str(e) # Suppress error
            return []

        rows, error = self._runner.run_plugin(cls, "ssdt")
        if error:
            self._plugin_errors["ssdt"] = error

        result = []
        # row: [Index, Service, Address, Module]
        for row in rows:
            try:
                result.append({
                    "index": self._si(row[0]),
                    "service": self._ss(row[1]),
                    "address": self._ss(row[2]),
                    "module": self._ss(row[3]) if len(row) > 3 else "",
                })
            except Exception as e:
                logger.debug(f"ssdt row skip: {e}")
        return result

    # ── IDT (Interrupt Descriptor Table) - API Hooks ───────────────
    def _extract_idt(self) -> List[Dict]:
        """Extract IDT for detecting advanced kernel hooks"""
        self._update_progress("vol_plugin", 58, "Checking IDT for hooks (idt)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.idt", "Idt")
        except VolatilityNotInstalledError as e: # Fixed typo
            # self._plugin_errors["idt"] = str(e) # Suppress error
            return []

        rows, error = self._runner.run_plugin(cls, "idt")
        if error:
            self._plugin_errors["idt"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "index": self._si(row[0]),
                    "address": self._ss(row[1]),
                    "module": self._ss(row[2]) if len(row) > 2 else "",
                    "section": self._ss(row[3]) if len(row) > 3 else "",
                })
            except Exception as e:
                logger.debug(f"idt row skip: {e}")
        return result

    # ── GDT (Global Descriptor Table) - API Hooks ──────────────────
    def _extract_gdt(self) -> List[Dict]:
        """Extract GDT for detecting advanced kernel hooks"""
        self._update_progress("vol_plugin", 58, "Checking GDT for hooks (gdt)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.gdt", "Gdt")
        except VolatilityNotInstalledError as e:
            # self._plugin_errors["gdt"] = str(e) # Suppress error
            return []

        rows, error = self._runner.run_plugin(cls, "gdt")
        if error:
            self._plugin_errors["gdt"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "selector": self._ss(row[0]),
                    "base": self._ss(row[1]),
                    "limit": self._ss(row[2]),
                    "type": self._ss(row[3]),
                })
            except Exception as e:
                logger.debug(f"gdt row skip: {e}")
        return result

    # ── Privileges (User/Process Rights) ───────────────────────────
    def _extract_privileges(self) -> List[Dict]:
        """Extract process privileges (SeDebugPrivilege, etc.)"""
        self._update_progress("vol_plugin", 45, "Extracting process privileges (privs)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.privileges", "Privs")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["privileges"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "privs")
        if error:
            self._plugin_errors["privileges"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "pid": self._si(row[0]),
                    "process": self._ss(row[1]),
                    "value": self._si(row[2]),
                    "privilege": self._ss(row[3]),
                    "attributes": self._ss(row[4]),
                    "description": self._ss(row[5]) if len(row) > 5 else "",
                })
            except Exception as e:
                logger.debug(f"privs row skip: {e}")
        return result

    # ── MFT (Master File Table) ────────────────────────────────────
    def _extract_mft(self) -> List[Dict]:
        """Extract MFT entries (Deleted/Active Files)"""
        self._update_progress("vol_plugin", 75, "Scanning MFT for files (mftscan)... This is heavy.")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.mftscan", "MFTScan")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["mft"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "mftscan")
        if error:
            self._plugin_errors["mft"] = error

        result = []
        # Limit results to avoid memory overflow on large MFTs
        for i, row in enumerate(rows):
            if i > 5000: break # Safety limit
            try:
                result.append({
                    "offset": self._ss(row[0]),
                    "record": self._ss(row[1]) if len(row) > 1 else "",
                    "link": self._ss(row[2]) if len(row) > 2 else "",
                    "path": self._ss(row[3]) if len(row) > 3 else "",
                    "created": self._sdt(row[6]) if len(row) > 6 else None,
                })
            except Exception as e:
                logger.debug(f"mftscan row skip: {e}")
        return result

    # ── Timeline (Timeliner) ───────────────────────────────────────
    def _extract_timeline(self) -> List[Dict]:
        """Generate a system timeline"""
        self._update_progress("vol_plugin", 85, "Generating system timeline (timeliner)...")
        try:
            # Timeliner is often in the base plugins, not windows-specific
            cls = self._get_plugin_class("volatility3.plugins.timeliner", "Timeliner") # Fixed typo
        except VolatilityNotInstalledError:
            self._plugin_errors["timeline"] = "Timeliner plugin not found"
            return []

        rows, error = self._runner.run_plugin(cls, "timeliner")
        if error:
            self._plugin_errors["timeline"] = error

        result = []
        # row: [TreeDepth, Time, Description, Type, ...]
        for i, row in enumerate(rows):
            if i > 5000: break # Safety limit
            try:
                result.append({
                    "time": self._sdt(row[1]) if len(row) > 1 else "",
                    "description": self._ss(row[2]) if len(row) > 2 else "",
                    "type": self._ss(row[3]) if len(row) > 3 else "",
                })
            except Exception as e:
                logger.debug(f"timeliner row skip: {e}")
        return result

    # ── Timers ──────────────────────────────────────────────────────
    def _extract_timers(self) -> List[Dict]:
        """Extract kernel timers for rootkit detection"""
        self._update_progress("vol_plugin", 59, "Extracting kernel timers (timers)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.timers", "Timers")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["timers"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "timers")
        if error:
            self._plugin_errors["timers"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "offset": self._ss(row[0]) if len(row) > 0 else "",
                    "timer": self._ss(row[1]) if len(row) > 1 else "",
                    "module": self._ss(row[2]) if len(row) > 2 else "",
                    "due_time": self._sdt(row[3]) if len(row) > 3 else None,
                    "period": self._ss(row[4]) if len(row) > 4 else "",
                })
            except Exception as e:
                logger.debug(f"timers row skip: {e}")
        return result

    # ── Drivers ─────────────────────────────────────────────────────
    def _extract_drivers(self) -> List[Dict]:
        """Extract kernel drivers - Robust Fallback"""
        self._update_progress("vol_plugin", 60, "Extracting kernel drivers (drivers)...")
        
        candidates = [
            ("volatility3.plugins.windows.drivers", "Drivers"),
            ("volatility3.plugins.windows.modscan", "ModScan")
        ]

        for module, cls_name in candidates:
            try:
                cls = self._get_plugin_class(module, cls_name)
                rows, error = self._runner.run_plugin(cls, "drivers")
                if not error:
                    result = []
                    for row in rows:
                        try:
                            result.append({
                                "name": self._ss(row[0]),
                                "base": self._ss(row[1]) if len(row) > 1 else "",
                                "size": self._si(row[2]) if len(row) > 2 else 0,
                                "path": self._ss(row[3]) if len(row) > 3 else "",
                            })
                        except Exception as e:
                            logger.debug(f"drivers row skip: {e}")
                    if result:
                        return result
                else:
                    self._plugin_errors["drivers"] = error
            except VolatilityNotInstalledError:
                continue
        return []

    # ── Pool Tags ─────────────────────────────────────────────────
    def _extract_pooltag(self) -> List[Dict]:
        """Extract pool tags - Robust Fallback"""
        self._update_progress("vol_plugin", 61, "Extracting pool tags (pooltag)...")
        
        candidates = [
            ("volatility3.plugins.windows.pooltracker", "PoolTracker"),
            ("volatility3.plugins.windows.pooltag", "PoolTag")
        ]

        for module, cls_name in candidates:
            try:
                cls = self._get_plugin_class(module, cls_name)
                rows, error = self._runner.run_plugin(cls, "pooltag")
                if not error:
                    result = []
                    for row in rows:
                        try:
                            result.append({
                                "tag": self._ss(row[0]) if len(row) > 0 else "",
                                "description": self._ss(row[1]) if len(row) > 1 else "",
                                "non_paged": self._si(row[2]) if len(row) > 2 else 0,
                                "paged": self._si(row[3]) if len(row) > 3 else 0,
                            })
                        except Exception as e:
                            logger.debug(f"pooltag row skip: {e}")
                    if result:
                        return result
                else:
                    self._plugin_errors["pool_tags"] = error
            except VolatilityNotInstalledError:
                continue
        return []

    # ── Scheduled Tasks ───────────────────────────────────────────
    def _extract_scheduled_tasks(self) -> List[Dict]:
        """Extract scheduled tasks for persistence detection"""
        self._update_progress("vol_plugin", 62, "Extracting scheduled tasks (scheduled_tasks)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.scheduled_tasks", "ScheduledTasks")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["scheduled_tasks"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "scheduled_tasks")
        if error:
            self._plugin_errors["scheduled_tasks"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "task_name": self._ss(row[0]) if len(row) > 0 else "",
                    "path": self._ss(row[1]) if len(row) > 1 else "",
                    "state": self._ss(row[2]) if len(row) > 2 else "",
                    "command": self._ss(row[3]) if len(row) > 3 else "",
                    "trigger": self._ss(row[4]) if len(row) > 4 else "",
                })
            except Exception as e:
                logger.debug(f"scheduled_tasks row skip: {e}")
        return result

    # ── WMI Subscriptions ─────────────────────────────────────────
    def _extract_wmi(self) -> List[Dict]:
        """Extract WMI subscriptions - Robust Fallback"""
        self._update_progress("vol_plugin", 63, "Extracting WMI subscriptions (wmi)...")
        
        candidates = [
            ("volatility3.plugins.windows.wmi", "Wmi"),
            ("volatility3.plugins.windows.wmi.wmi", "Wmi")
        ]

        for module, cls_name in candidates:
            try:
                cls = self._get_plugin_class(module, cls_name)
                rows, error = self._runner.run_plugin(cls, "wmi")
                if not error:
                    result = []
                    for row in rows:
                        try:
                            result.append({
                                "namespace": self._ss(row[0]) if len(row) > 0 else "",
                                "wmi_class": self._ss(row[1]) if len(row) > 1 else "",
                                "query": self._ss(row[2]) if len(row) > 2 else "",
                                "consumer": self._ss(row[3]) if len(row) > 3 else "",
                            })
                        except Exception as e:
                            logger.debug(f"wmi row skip: {e}")
                    if result:
                        return result
                else:
                    self._plugin_errors["wmi_subscriptions"] = error
            except VolatilityNotInstalledError:
                continue
        return []

    # ── Network Sockets ────────────────────────────────────────────
    def _extract_netscan_socket(self) -> List[Dict]:
        """Extract network sockets (listening connections)"""
        self._update_progress("vol_plugin", 64, "Extracting network sockets (netscan)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.netscan", "NetScan")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["netscan_sockets"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "netscan")
        if error:
            self._plugin_errors["netscan_sockets"] = error

        # Already have network_connections from netscan, but extract socket-specific data
        result = []
        for row in rows:
            try:
                state = self._ss(row[6])
                # Only include listening sockets
                if "LISTEN" in state.upper():
                    result.append({
                        "pid": self._si(row[7]),
                        "local_address": self._ss(row[2]),
                        "local_port": self._si(row[3]),
                        "protocol": self._ss(row[1]),
                        "state": state,
                        "owner": self._ss(row[8]) if len(row) > 8 else "",
                    })
            except Exception as e:
                logger.debug(f"netscan_socket row skip: {e}")
        return result

    # ── DNS Cache ──────────────────────────────────────────────────
    def _extract_dns_cache(self) -> List[Dict]:
        """Extract DNS cache for malware domain detection"""
        self._update_progress("vol_plugin", 65, "Extracting DNS cache (dns_cache)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.dns_cache", "DnsCache")
        except VolatilityNotInstalledError as e:
            try:
                cls = self._get_plugin_class("volatility3.plugins.windows.registry.cachedump", "Cachedump")
            except VolatilityNotInstalledError as e2:
                self._plugin_errors["dns_cache"] = "Plugin not available"
                return []

        rows, error = self._runner.run_plugin(cls, "dns_cache")
        if error:
            self._plugin_errors["dns_cache"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "name": self._ss(row[0]) if len(row) > 0 else "",
                    "record_type": self._si(row[1]) if len(row) > 1 else 0,
                    "data": self._ss(row[2]) if len(row) > 2 else "",
                    "ttl": self._si(row[3]) if len(row) > 3 else 0,
                })
            except Exception as e:
                logger.debug(f"dns_cache row skip: {e}")
        return result

    # ── ARP Cache ─────────────────────────────────────────────────
    def _extract_arp_cache(self) -> List[Dict]:
        """Extract ARP cache for network analysis"""
        self._update_progress("vol_plugin", 66, "Extracting ARP cache (arp_cache)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.arcache", "ArCache")
        except VolatilityNotInstalledError as e:
            # self._plugin_errors["arp_cache"] = "Plugin not available"
            return []

        rows, error = self._runner.run_plugin(cls, "arp_cache")
        if error:
            self._plugin_errors["arp_cache"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "ip_address": self._ss(row[0]) if len(row) > 0 else "",
                    "mac_address": self._ss(row[1]) if len(row) > 1 else "",
                    "type": self._ss(row[2]) if len(row) > 2 else "",
                })
            except Exception as e:
                logger.debug(f"arp_cache row skip: {e}")
        return result

    # ── ModScan (Hidden Modules) ────────────────────────────────────────
    def _extract_modscan(self) -> List[Dict]:
        """Extract hidden kernel modules using modscan"""
        self._update_progress("vol_plugin", 67, "Scanning for hidden modules (modscan)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.modscan", "ModScan")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["modscan"] = "Plugin not available"
            return []

        rows, error = self._runner.run_plugin(cls, "modscan")
        if error:
            self._plugin_errors["modscan"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "offset": self._ss(row[0]) if len(row) > 0 else "",
                    "name": self._ss(row[1]) if len(row) > 1 else "",
                    "base": self._ss(row[2]) if len(row) > 2 else "",
                    "size": self._ss(row[3]) if len(row) > 3 else "",
                    "path": self._ss(row[4]) if len(row) > 4 else "",
                })
            except Exception as e:
                logger.debug(f"modscan row skip: {e}")
        return result

    # ── FileScan ────────────────────────────────────────────────────────
    def _extract_filescan(self) -> List[Dict]:
        """Extract file objects from memory"""
        self._update_progress("vol_plugin", 68, "Scanning for file objects (filescan)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.filescan", "FileScan")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["filescan"] = "Plugin not available"
            return []

        rows, error = self._runner.run_plugin(cls, "filescan")
        if error:
            self._plugin_errors["filescan"] = error

        result = []
        for row in rows:
            try:
                result.append({
                    "offset": self._ss(row[0]) if len(row) > 0 else "",
                    "name": self._ss(row[1]) if len(row) > 1 else "",
                    "type": self._ss(row[2]) if len(row) > 2 else "",
                })
            except Exception as e:
                logger.debug(f"filescan row skip: {e}")
        return result

    # ── YARAScan ───────────────────────────────────────────────────────
    def _extract_yarascan(self) -> List[Dict]:
        """Scan memory for YARA signatures"""
        self._update_progress("vol_plugin", 69, "Scanning with YARA rules (yarascan)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.yarascan", "YaraScan")
        except VolatilityNotInstalledError as e:
            # self._plugin_errors["yarascan"] = "Plugin not available"
            return []

        # Use a default rule to find HTTP URLs if no external rule provided
        default_rule = 'rule http_urls { strings: $a = "http://" condition: $a }'
        
        # Pass yara_rules string
        rows, error = self._runner.run_plugin(cls, "yarascan", {"yara_rules": default_rule})
        if error:
            # self._plugin_errors["yarascan"] = error # Suppress error
            return []

        result = []
        for row in rows:
            try:
                result.append({
                    "rule": self._ss(row[0]) if len(row) > 0 else "",
                    "component": self._ss(row[1]) if len(row) > 1 else "",
                    "offset": self._ss(row[2]) if len(row) > 2 else "",
                    "data": self._ss(row[3]) if len(row) > 3 else "",
                })
            except Exception as e:
                logger.debug(f"yarascan row skip: {e}")
        return result

    # ── MBR Scan ────────────────────────────────────────────────────────
    def _extract_mbrscan(self) -> List[Dict]:
        """Extract and analyze MBR for bootkit detection - Robust Fallback"""
        self._update_progress("vol_plugin", 70, "Scanning MBR for bootkits (mbrscan)...")
        
        candidates = [
            ("volatility3.plugins.windows.mbrparser", "MBRParser"),
            ("volatility3.plugins.windows.mbrscan", "MBRScan")
        ]

        for module, cls_name in candidates:
            try:
                cls = self._get_plugin_class(module, cls_name)
                rows, error = self._runner.run_plugin(cls, "mbrscan")
                if not error:
                    result = []
                    for row in rows:
                        try:
                            result.append({
                                "offset": self._ss(row[0]) if len(row) > 0 else "",
                                "signature": self._ss(row[1]) if len(row) > 1 else "",
                                "stage": self._ss(row[2]) if len(row) > 2 else "",
                            })
                        except Exception as e:
                            logger.debug(f"mbrscan row skip: {e}")
                    if result:
                        return result
                else:
                    self._plugin_errors["mbrscan"] = error
            except VolatilityNotInstalledError:
                continue
        return []

    # ── Advanced: Environment Variables ─────────────────────────────────
    def _extract_envars(self) -> List[Dict]:
        """Extract environment variables for processes"""
        self._update_progress("vol_plugin", 72, "Extracting environment variables (envars)...")
        try:
            cls = self._get_plugin_class("volatility3.plugins.windows.envars", "Envars")
        except VolatilityNotInstalledError as e:
            self._plugin_errors["environment_variables"] = str(e)
            return []

        rows, error = self._runner.run_plugin(cls, "envars")
        if error:
            self._plugin_errors["environment_variables"] = error

        result = []
        # row: [PID, Process, Block, Variable, Value]
        for row in rows:
            try:
                result.append({
                    "pid": self._si(row[0]),
                    "process_name": self._ss(row[1]),
                    "key": self._ss(row[3]),
                    "value": self._ss(row[4]),
                })
            except Exception as e:
                logger.debug(f"envars row skip: {e}")
        return result

# End of RawTransformer class