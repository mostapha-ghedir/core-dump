from datetime import datetime
from typing import List, Optional, Dict, Any, Union
from enum import Enum
from pydantic import BaseModel, Field, validator, field_validator


# ==========================================================
# ENUMS
# ==========================================================

class AnalysisStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ErrorCode(str, Enum):
    FILE_NOT_FOUND = "file_not_found"
    INVALID_JSON = "invalid_json"
    VALIDATION_ERROR = "validation_error"
    EXTRACTION_ERROR = "extraction_error"
    ANALYSIS_ERROR = "analysis_error"
    UNKNOWN_ERROR = "unknown_error"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ==========================================================
# ADVANCED ENUMS FOR NEW DETECTION TYPES
# ==========================================================

class ProcessAnomalyType(str, Enum):
    """Types of process anomalies"""
    HIDDEN_PROCESS = "hidden_process"
    TIMESTAMP_ANOMALY = "timestamp_anomaly"
    PARENT_PROCESS_SPOOFING = "parent_process_spoofing"
    DISABLED_TASK_MANAGER = "task_manager_disabled"
    PROCESS_FROM_NULL = "process_from_null"
    SUSPICIOUS_PID = "suspicious_pid"
    UNUSUAL_CREATION_TIME = "unusual_creation_time"
    TERMINATED_BUT_ACTIVE = "terminated_but_active"
    MASQUERADING = "masquerading"


class PowerShellThreatType(str, Enum):
    """Types of PowerShell threats"""
    ENCODED_COMMAND = "encoded_command"
    BASE64_ENCODED = "base64_encoded"
    OBFUSCATED_SCRIPT = "obfuscated_script"
    DOWNLOAD_CRADLE = "download_cradle"
    REFLECTION_LOAD = "reflection_load"
    POWERSHELL_DOWNLOADSTRING = "downloadstring"
    POWERSHELL_INVOKE_EXPRESSION = "invoke_expression"
    AMSI_BYPASS = "amsi_bypass"
    CONSTABLE_BYPASS = "constable_bypass"
    CONSTRAINED_LANGUAGE_BYPASS = "constrained_language_bypass"
    POWERSHELL_COM = "powershell_com"
    ENCRYPTED_SCRIPT_BLOCK = "encrypted_script_block"
    LOGGING_BYPASS = "logging_bypass"
    POWERSHELL_WITHOUT_POWERSHELL = "powershell_without_powershell"
    POWERSHELL_PERSISTENCE = "powershell_persistence"
    POWERSHELL_INJECTION = "powershell_injection"
    LATERAL_MOVEMENT = "lateral_movement"
    POST_EXPLOITATION = "post_exploitation"
    DEFENSE_EVASION = "defense_evasion"


class InjectionType(str, Enum):
    """Types of code injection"""
    DLL_INJECTION = "dll_injection"
    PROCESS_HOLLOWING = "process_hollowing"
    REFLECTIVE_DLL_INJECTION = "reflective_dll_injection"
    APC_INJECTION = "apc_injection"
    THREAD_HIJACKING = "thread_hijacking"
    EARLY_BIRD_INJECTION = "early_bird_injection"
    SECTION_INJECTION = "section_injection"
    SHELLCODE_INJECTION = "shellcode_injection"
    PROCESS_DOPPELGANGING = "process_doppelganging"
    PROCESS_HERPADERPING = "process_herpaderping"
    ATOM_BOMBING = "atom_bombing"
    IAT_HOOKING = "iat_hooking"
    INLINE_HOOKING = "inline_hooking"
    PROPOXYSTUB_INJECTION = "proxystub_injection"


class RansomwareFamily(str, Enum):
    """Known ransomware families"""
    LOCKBIT = "lockbit"
    BLACKCAT = "blackcat"
    RYUK = "ryuk"
    REVIL = "revil"
    MAZE = "maze"
    CONTI = "conti"
    BABUK = "babuk"
    DARKSIDE = "darkside"
    BLACKMATTER = "blackmatter"
    HIVE = "hive"
    CLOP = "clop"
    WANNACRY = "wannacry"
    NOTPETYA = "notpetya"
    CERBER = "cerber"
    LOCKY = "locky"
    PHOBOS = "phobos"
    DHARM = "dharma"
    CRYSIS = "crysis"
    UNKNOWN = "unknown"


class RansomwareIndicatorType(str, Enum):
    """Types of ransomware indicators"""
    MASS_FILE_ENCRYPTION = "mass_file_encryption"
    RANSOM_NOTE_CREATION = "ransom_note_creation"
    SHADOW_COPY_DELETION = "shadow_copy_deletion" # T1490
    BACKUP_DELETION = "backup_deletion" # T1490
    CRYPTO_KEY_DETECTION = "crypto_key_detection"
    HIGH_ENTROPY_REGION = "high_entropy_region"
    ENCRYPTION_API_CALLS = "encryption_api_calls"
    SECURITY_BYPASS = "security_bypass" # T1562
    PROCESS_INJECTION_RANSOM = "process_injection_ransom" # T1055
    C2_COMMUNICATION = "c2_communication" # T1071
    ENCRYPTED_FILE_EXTENSION = "encrypted_file_extension"
    PERSISTENCE_MECHANISM = "persistence_mechanism" # T1547
    KNOWN_RANSOM_EXTENSION = "known_ransom_extension"
    RANSOMWARE_FAMILY_MATCH = "ransomware_family_match"
    SUSPICIOUS_FILE_HANDLE = "suspicious_file_handle"
    TOR_CONNECTION = "tor_connection"
    FILE_MODIFICATION_FLOOD = "file_modification_flood"


class RootkitIndicatorType(str, Enum):
    """Types of rootkit/malware indicators"""
    INLINE_HOOK = "inline_hook"
    IAT_HOOK = "iat_hook"
    EAT_HOOK = "eat_hook"
    SSDT_HOOK = "ssdt_hook"
    IDT_HOOK = "idt_hook"
    DKOM_PROCESS_HIDING = "dkom_process_hiding"
    DEVICE_DRIVER_HIDING = "device_driver_hiding"
    NETWORK_HIDING = "network_hiding"
    KEYBOARD_HOOK = "keyboard_hook"
    FILTER_DRIVER = "filter_driver"
    IRP_HOOK = "irp_hook"
    CALLBACK_ABUSE = "callback_abuse"
    TIMER_ABUSE = "timer_abuse"
    GDT_LDT_ANOMALY = "gdt_ldt_anomaly"
    HIDDEN_MODULE = "hidden_module"
    BOOTKIT_INFECTION = "bootkit_infection"
    SYSTEM_THREAD_HIJACKING = "system_thread_hijacking"
    USER_MODE_HOOK = "user_mode_hook"
    HYPERVISOR_ROOTKIT = "hypervisor_rootkit"
    VBR_MODIFICATION = "vbr_modification"
    CODE_INTEGRITY_VIOLATION = "code_integrity_violation"


class C2IndicatorType(str, Enum):
    """Types of C2 indicators"""
    KNOWN_C2_IP = "known_c2_ip"
    KNOWN_C2_DOMAIN = "known_c2_domain"
    BEACONING_PATTERN = "beaconing_pattern"
    DNS_TUNNELING = "dns_tunneling"
    FASTFLUX = "fastflux"
    DGA_DETECTED = "dga_detected"
    SUSPICIOUS_DNS = "suspicious_dns"
    SUSPICIOUS_WEB_TRAFFIC = "suspicious_web_traffic"
    LONG_POLLING = "long_polling"
    ENCRYPTED_C2 = "encrypted_c2"
    DOMAIN_FRONTING = "domain_fronting"
    NAMED_PIPE_C2 = "named_pipe_c2"
    C2_FRAMEWORK_DETECTED = "c2_framework_detected"
    PROTOCOL_ANOMALY = "protocol_anomaly"


class FilelessIndicatorType(str, Enum):
    """Types of fileless attack indicators"""
    WMI_PERSISTENCE = "wmi_persistence"
    REGISTRY_PERSISTENCE = "registry_persistence"
    REGISTRY_BASED = "registry_based"
    SCHEDULED_TASK_PERSISTENCE = "scheduled_task_persistence"
    SCHEDULED_TASK = "scheduled_task"
    SERVICE_PERSISTENCE = "service_persistence"
    POWERSHELL_EMBEDDED = "powershell_embedded"
    POWERSHELL_DOWNLOAD = "powershell_download"
    POWERSHELL_ENCODED = "powershell_encoded"
    OFFICE_MACRO = "office_macro"
    LIVING_OFF_LAND = "living_off_land"
    REGASM_WSCRIPT = "regasm_wscript"
    MSHTA_EXECUTION = "mshta_execution"
    DOTNET_REFLECTION = "dotnet_reflection"
    AMSI_BYPASS = "amsi_bypass"
    ETW_BYPASS = "etw_bypass"
    MEMORY_ONLY_SCRIPT = "memory_only_script"
    MEMORY_ONLY = "memory_only"
    WMI_EVENT_SUBSCRIPTION = "wmi_event_subscription"


class HandleIndicatorType(str, Enum):
    """Types of handle manipulation indicators"""
    LSASS_ACCESS = "lsass_access"
    PROCESS_INJECTION = "process_injection"
    TOKEN_THEFT = "token_theft"
    NAMED_PIPE_ABUSE = "named_pipe_abuse"
    MUTEX_ANOMALY = "mutex_anomaly"
    REGISTRY_ABUSE = "registry_abuse"
    DESKTOP_ACCESS = "desktop_access"
    SUSPICIOUS_FILE_ACCESS = "suspicious_file_access"
    SERVICE_MANIPULATION = "service_manipulation"
    HANDLE_LEAK = "handle_leak"
    CROSS_SESSION = "cross_session_access"
    SENSITIVE_HIVE_ACCESS = "sensitive_hive_access"


class DefenseEvasionIndicatorType(str, Enum):
    """Types of Defense Evasion indicators"""
    DEFENDER_DISABLE = "defender_disable"
    LOG_CLEARING = "log_clearing"
    AMSI_BYPASS = "amsi_bypass"
    ETW_BYPASS = "etw_bypass"
    ETW_TAMPERING = "etw_tampering"
    FIREWALL_DISABLE = "firewall_disable"
    SECURITY_SERVICE_STOP = "security_service_stop"
    UNUSUAL_PARENT = "unusual_parent"
    TIMESTOMPING = "timestomping"
    OBFUSCATION = "obfuscation"
    DLL_HIJACKING = "dll_hijacking"
    PROCESS_MASQUERADING = "process_masquerading"

class LateralMovementIndicatorType(str, Enum):
    """Types of Lateral Movement indicators"""
    REMOTE_EXECUTION = "remote_execution"
    SMB_ACTIVITY = "smb_activity"
    WINRM_ACTIVITY = "winrm_activity"
    RDP_ACTIVITY = "rdp_activity"
    ADMIN_SHARE_ACCESS = "admin_share_access"
    WMI_LATERAL = "wmi_lateral"
    PASS_THE_HASH = "pass_the_hash"
    PASS_THE_TICKET = "pass_the_ticket"
    WMI_IMPERSONATION = "wmi_impersonation"
    SCHEDULE_TASK = "schedule_task"

class PrivilegeEscalationIndicatorType(str, Enum):
    """Types of Privilege Escalation indicators"""
    UAC_BYPASS = "uac_bypass"
    TOKEN_MANIPULATION = "token_manipulation"
    NAMED_PIPE_IMPERSONATION = "named_pipe_impersonation"
    UNQUOTED_SERVICE_PATH = "unquoted_service_path"
    VULNERABLE_DRIVER = "vulnerable_driver"
    SERVICE_CONFIG = "service_config"
    DLL_SEARCH_ORDER = "dll_search_order"
    KERNEL_EXPLOIT = "kernel_exploit"
    PRIVILEGED_ACCOUNT = "privileged_account"

class ExfiltrationIndicatorType(str, Enum):
    """Types of Exfiltration indicators"""
    DATA_STAGING = "data_staging"
    DATA_TRANSFER = "data_transfer"
    ARCHIVE_CREATION = "archive_creation"
    NON_BROWSER_UPLOAD = "non_browser_upload"
    DNS_EXFILTRATION = "dns_exfiltration"
    ENCRYPTED_CHANNEL = "encrypted_channel"

class MasqueradingIndicatorType(str, Enum):
    """Types of Masquerading indicators"""
    PROCESS_NAME_SPOOFING = "process_name_spoofing"
    PATH_MASQUERADING = "path_masquerading"
    EXTENSION_SPOOFING = "extension_spoofing"
    DLL_MASQUERADING = "dll_masquerading"
    SERVICE_MASQUERADING = "service_masquerading"
    PARENT_CHILD_MASQUERADING = "parent_child_masquerading"
    TIMESTOMPING = "timestomping"
    RLO_SPOOFING = "rlo_spoofing"
    DOUBLE_EXTENSION = "double_extension"
    SYSTEM_PROCESS_IMPERSONATION = "system_process_impersonation"
    SIGNATURE_MISMATCH = "signature_mismatch"


class PersistenceIndicatorType(str, Enum):
    """Types of Persistence indicators"""
    REGISTRY_RUN_KEY = "registry_run_key"
    SCHEDULED_TASK = "scheduled_task"
    SERVICE_PERSISTENCE = "service_persistence"
    WMI_SUBSCRIPTION = "wmi_subscription"
    STARTUP_FOLDER = "startup_folder"
    BOOTKIT = "bootkit"
    COM_HIJACKING = "com_hijacking"
    BROWSER_EXTENSION = "browser_extension"
    OFFICE_ADDIN = "office_addin"
    LOGIN_SCRIPT = "login_script"
    DLL_HIJACKING = "dll_hijacking"
    KERNEL_MODULE = "kernel_module"
    IFEO_HIJACKING = "ifeo_hijacking"
    APPCERT_DLL = "appcert_dll"
    TIME_PROVIDER = "time_provider"
    PRINT_MONITOR = "print_monitor"
    WINLOGON_HELPER = "winlogon_helper"
    ACCESSIBILITY_BACKDOOR = "accessibility_backdoor"


class IndicatorConfidence(str, Enum):
    """Confidence levels for detections"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"


class AttackStage(str, Enum):
    """MITRE ATT&CK-like attack progression stages"""
    RECONNAISSANCE = "reconnaissance"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    COMMAND_AND_CONTROL = "command_and_control"
    LATERAL_MOVEMENT = "lateral_movement"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"

# ==========================================================
# BASE MIXIN
# ==========================================================

class IndicatorMixin(BaseModel):
    is_suspicious: bool = False
    flags: List[str] = Field(default_factory=list)


# ==========================================================
# SUB-MODELS (NEW) - نماذج جديدة للبيانات العميقة
# ==========================================================

class HandleModel(IndicatorMixin):
    """Represents an open handle in a process"""
    handle_id: Optional[str] = None
    type: str  # File, Key, Mutex, Process, etc.
    name: str  # The object name
    access_mask: Optional[str] = None


class VADModel(IndicatorMixin):
    """Represents a Virtual Address Descriptor (Memory Region)"""
    start: str
    end: str
    tag: str
    protection: str  # PAGE_EXECUTE_READWRITE etc.
    filename: Optional[str] = None
    is_private: bool = False


class ThreadModel(IndicatorMixin):
    """Represents a thread within a process"""
    tid: int
    start_address: Optional[str] = None
    service_name: Optional[str] = None  # If associated with a service


class EnvironmentVariableModel(BaseModel):
    key: str
    value: str


# ==========================================================
# CORE DATA MODELS
# ==========================================================

class ProcessModel(IndicatorMixin):
    pid: int
    name: str
    ppid: Optional[int] = None
    path: Optional[str] = None
    command_line: Optional[str] = None
    # Extended Metadata
    offset: Optional[str] = None
    threads_count: Optional[int] = 0
    handles_count: Optional[int] = 0
    session_id: Optional[int] = None
    wow64: bool = False
    # --- حقول جديدة للتحليل العميق ---
    create_time: Optional[datetime] = None
    exit_time: Optional[datetime] = None
    user: Optional[str] = None  # SID or Username
    integrity_level: Optional[str] = None  # High, Medium, System

    # Relations (ستكون فارغة في الوضع الخفيف)
    handles: List[HandleModel] = Field(default_factory=list)
    threads: List[ThreadModel] = Field(default_factory=list)
    env_vars: List[EnvironmentVariableModel] = Field(default_factory=list)

    # Metatdata
    is_hidden: bool = False  # Confirmed by psscan vs pslist


class NetworkConnectionModel(IndicatorMixin):
    pid: int
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    protocol: str
    state: Optional[str] = None
    create_time: Optional[datetime] = None  # متى تم رصد الاتصال
    process_name: Optional[str] = None  # لسهولة الربط


class DLLModel(IndicatorMixin):
    pid: int
    dll_name: str
    path: Optional[str] = None
    base_address: Optional[str] = None
    size: Optional[int] = None
    load_time: Optional[datetime] = None
    is_unsigned: bool = False


class EntropyRegionModel(IndicatorMixin):
    pid: int
    process_name: Optional[str] = None
    base_address: str
    entropy: float
    size: Optional[int] = None
    protection: Optional[str] = None


class SuspiciousStringModel(IndicatorMixin):
    pid: Optional[int] = None
    process_name: Optional[str] = None
    value: str
    address: Optional[str] = None
    encoding: Optional[str] = None  # Unicode/Ascii
    severity: RiskLevel = RiskLevel.MEDIUM


class ServiceModel(IndicatorMixin):
    """New model for Windows Services"""
    name: str
    display_name: str
    state: str  # Changed from status to state to match RawTransformer
    pid: Optional[int] = None
    binary_path: Optional[str] = None
    start_type: Optional[str] = None
    account: Optional[str] = None


class RegistryKeyModel(IndicatorMixin):
    """New model for persistence keys / artifacts"""
    path: str  # Changed from key_path to match input data
    value_name: str
    value_data: str
    last_write_time: Optional[datetime] = None


# ==========================================================
# PROGRESS TRACKING
# ==========================================================

class AnalysisProgress(BaseModel):
    stage: str  # e.g. "validating", "extracting", "analyzing", "detecting"
    percentage: int = 0  # 0 - 100
    message: Optional[str] = None
    started_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


# ==========================================================
# ADVANCED DETECTION MODELS
# ==========================================================

class ProcessAnomalyModel(IndicatorMixin):
    """Model for process anomalies/hidden processes"""
    pid: int
    process_name: str
    anomaly_type: ProcessAnomalyType
    description: str
    parent_pid: Optional[int] = None
    parent_name: Optional[str] = None
    creation_time: Optional[str] = None
    path: Optional[str] = None
    severity: RiskLevel = RiskLevel.MEDIUM


class PowerShellThreatModel(IndicatorMixin):
    """Model for PowerShell threats"""
    pid: int
    process_name: str
    threat_type: PowerShellThreatType
    command: str
    description: str
    encoded_content: Optional[str] = None
    decoded_content: Optional[str] = None
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.EXECUTION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH


class DefenseEvasionIndicatorModel(IndicatorMixin):
    """Model for Defense Evasion indicators"""
    pid: int
    process_name: str
    indicator_type: DefenseEvasionIndicatorType
    description: str
    command: Optional[str] = None
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.DEFENSE_EVASION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH

class LateralMovementIndicatorModel(IndicatorMixin):
    """Model for Lateral Movement indicators"""
    pid: int
    process_name: str
    indicator_type: LateralMovementIndicatorType
    description: str
    target_ip: Optional[str] = None
    command: Optional[str] = None
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.LATERAL_MOVEMENT
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH

class PrivilegeEscalationIndicatorModel(IndicatorMixin):
    """Model for Privilege Escalation indicators"""
    pid: int
    process_name: str
    indicator_type: PrivilegeEscalationIndicatorType
    description: str
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.PRIVILEGE_ESCALATION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH

class ExfiltrationIndicatorModel(IndicatorMixin):
    """Model for Exfiltration indicators"""
    pid: int
    process_name: str
    indicator_type: ExfiltrationIndicatorType
    description: str
    destination: Optional[str] = None
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.EXFILTRATION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH

class InjectionIndicatorModel(IndicatorMixin):
    """Model for code injection indicators"""
    pid: int
    target_process_name: str
    injection_type: InjectionType
    source_pid: Optional[int] = None
    source_process_name: Optional[str] = None
    injected_code_address: Optional[str] = None
    injected_dll: Optional[str] = None
    description: str
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.DEFENSE_EVASION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    
    severity: RiskLevel = RiskLevel.HIGH


class RansomwareIndicatorModel(IndicatorMixin):
    """Model for ransomware indicators"""
    pid: Optional[int] = None
    process_name: str
    indicator_type: RansomwareIndicatorType
    description: str
    detected_key: Optional[str] = None
    encrypted_extensions: Optional[List[str]] = None
    ransom_note_content: Optional[str] = None
    ransom_note_filename: Optional[str] = None
    encryption_method: Optional[str] = None
    target_directory: Optional[str] = None
    ransomware_family: Optional[RansomwareFamily] = RansomwareFamily.UNKNOWN
    encryption_keys_found: List[str] = Field(default_factory=list) # e.g., ["AES-256", "RSA-2048"]
    targeted_extensions: List[str] = Field(default_factory=list) # e.g., [".doc", ".jpg"]
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.IMPACT
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.CRITICAL


class RootkitIndicatorModel(IndicatorMixin):
    """Model for rootkit/malware indicators"""
    pid: int
    process_name: str
    indicator_type: RootkitIndicatorType
    description: str
    hooked_function: Optional[str] = None
    module_name: Optional[str] = None
    address: Optional[str] = None
    original_address: Optional[str] = None
    
    rootkit_type: str = "Unknown" # Kernel Mode, User Mode, Bootkit
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.PERSISTENCE
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH


class C2IndicatorModel(IndicatorMixin):
    """Model for C2/beaconing indicators"""
    pid: int
    process_name: str
    indicator_type: C2IndicatorType
    description: str
    
    # New fields for advanced C2 detection
    remote_address: Optional[str] = None
    remote_port: Optional[int] = None
    c2_framework: Optional[str] = None  # e.g., "Cobalt Strike", "Sliver", "Metasploit"
    detection_method: Optional[str] = None # e.g., "Beaconing Analysis", "DGA Detection", "JARM Fingerprint"
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.COMMAND_AND_CONTROL
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None # Raw data/details supporting the detection
    
    # Legacy fields (kept for compatibility, but new fields are preferred)
    severity: RiskLevel = RiskLevel.CRITICAL


class FilelessIndicatorModel(IndicatorMixin):
    """Model for fileless attack indicators"""
    pid: int
    process_name: str
    indicator_type: FilelessIndicatorType
    description: str
    persistence_location: Optional[str] = None
    registry_key: Optional[str] = None
    wmi_class: Optional[str] = None
    scheduled_task: Optional[str] = None
    command: Optional[str] = None
    decoded_command: Optional[str] = None # Decoded PowerShell/Base64
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.EXECUTION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    
    severity: RiskLevel = RiskLevel.HIGH


class HandleIndicatorModel(IndicatorMixin):
    """Model for Handle Manipulation indicators"""
    pid: int
    process_name: str
    handle_id: Optional[str] = None
    handle_type: str
    handle_name: str
    indicator_type: HandleIndicatorType
    description: str
    granted_access: Optional[str] = None
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.PRIVILEGE_ESCALATION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH


class MasqueradingIndicatorModel(IndicatorMixin):
    """Model for Masquerading indicators"""
    pid: int
    process_name: str
    indicator_type: MasqueradingIndicatorType
    description: str
    original_name: Optional[str] = None
    expected_path: Optional[str] = None
    actual_path: Optional[str] = None
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.DEFENSE_EVASION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH


class PersistenceIndicatorModel(IndicatorMixin):
    """Model for Persistence indicators"""
    pid: int = 0
    process_name: str = "unknown"
    indicator_type: PersistenceIndicatorType
    description: str
    location: Optional[str] = None
    command: Optional[str] = None
    decoded_command: Optional[str] = None
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.PERSISTENCE
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH


class DefenseEvasionIndicatorModel(IndicatorMixin):
    """Model for Defense Evasion indicators"""
    pid: int
    process_name: str
    indicator_type: DefenseEvasionIndicatorType
    description: str
    command: Optional[str] = None
    
    confidence: IndicatorConfidence = IndicatorConfidence.MEDIUM
    attack_stage: Optional[AttackStage] = AttackStage.DEFENSE_EVASION
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    severity: RiskLevel = RiskLevel.HIGH


# ==========================================================
# THREAT SUMMARY
# ==========================================================

class ThreatSummary(BaseModel):
    total_indicators: int = 0
    overall_risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW
    # Indicator counts
    process_anomaly_count: int = 0
    powershell_threat_count: int = 0
    injection_count: int = 0
    ransomware_count: int = 0
    rootkit_count: int = 0
    c2_count: int = 0
    fileless_count: int = 0
    handle_count: int = 0
    masquerading_count: int = 0
    ransomware_count: int = 0 # Added for consistency
    persistence_count: int = 0
    defense_evasion_count: int = 0
    lateral_movement_count: int = 0
    privilege_escalation_count: int = 0
    exfiltration_count: int = 0


# ==========================================================
# METADATA
# ==========================================================

class AnalysisMetadata(BaseModel):
    source_file: str
    analysis_time: datetime
    duration_seconds: Optional[float] = None
    total_processes: int = 0
    total_connections: int = 0
    total_dlls: int = 0
    total_entropy_regions: int = 0
    total_suspicious_strings: int = 0
    total_autoruns: int = 0 # Added for the new plugin
    total_services: int = 0
    total_registry_keys: int = 0
    # Advanced counts
    total_process_anomalies: int = 0
    total_powershell_threats: int = 0
    total_injection_indicators: int = 0
    total_ransomware_indicators: int = 0
    total_rootkit_indicators: int = 0
    total_c2_indicators: int = 0
    total_fileless_indicators: int = 0
    total_handle_indicators: int = 0
    total_masquerading_indicators: int = 0
    total_persistence_indicators: int = 0
    total_defense_evasion_indicators: int = 0
    total_lateral_movement_indicators: int = 0
    total_privilege_escalation_indicators: int = 0
    total_exfiltration_indicators: int = 0


# ==========================================================
# PHASE 2 ADVANCED DATA MODELS
# ==========================================================

class VADRegionModel(IndicatorMixin):
    """Virtual Address Descriptor region - memory region analysis"""
    pid: int
    process_name: Optional[str] = None
    start: str
    end: str
    tag: str
    protection: str
    commit_charge: Optional[int] = None
    private_memory: bool = False
    mapped_file: Optional[str] = None
    entropy: Optional[float] = None
    is_suspicious: bool = False


class ThreadInfoModel(IndicatorMixin):
    """Thread information within a process"""
    pid: int = 0
    tid: int
    process_name: Optional[str] = ""
    start_address: Optional[str] = None
    priority: Optional[int] = None
    state: Optional[str] = None
    win32_start_addr: Optional[str] = None
    is_suspicious: bool = False


class HiddenProcessModel(IndicatorMixin):
    """Hidden process detected via psscan (DKOM detection)"""
    pid: int
    ppid: Optional[int] = None
    name: str
    offset: Optional[str] = None
    threads: int = 0
    handles: int = 0
    session_id: int = 0
    create_time: Optional[str] = None
    exit_time: Optional[str] = None
    detection_method: str = "psscan"


class SSDTEntryModel(IndicatorMixin):
    """System Service Descriptor Table entry - for rootkit detection"""
    index: int
    service: str
    address: str
    module: str
    is_hooked: bool = False


class KernelTimerModel(IndicatorMixin):
    """Kernel timer - for rootkit detection"""
    offset: str
    timer: str
    module: str
    due_time: Optional[str] = None
    period: Optional[Union[str, int]] = None


class DriverModel(IndicatorMixin):
    """Kernel driver information"""
    name: str
    base: str
    size: int
    path: str
    is_signed: bool = False


class PoolTagModel(IndicatorMixin):
    """Pool tag - for malware detection"""
    tag: str
    description: Optional[str] = None
    non_paged: int = 0
    paged: int = 0
    is_suspicious: bool = False


class ScheduledTaskModel(IndicatorMixin):
    """Scheduled task - for persistence detection"""
    task_name: str
    path: str
    state: str = ""
    command: str
    trigger: Optional[str] = None


class WMISubscriptionModel(IndicatorMixin):
    """WMI subscription - for fileless persistence detection"""
    namespace: str = "root\\subscription"
    wmi_class: str
    query: str
    consumer: Optional[str] = None


class NetworkSocketModel(IndicatorMixin):
    """Network socket (listening connection)"""
    pid: int
    local_address: str
    local_port: int
    protocol: str
    state: str = ""
    owner: Optional[str] = None


class DNSCacheModel(IndicatorMixin):
    """DNS cache entry"""
    name: str
    record_type: Optional[int] = None
    data: Optional[str] = None
    ttl: Optional[int] = None


class ARPCacheModel(IndicatorMixin):
    """ARP cache entry"""
    ip_address: str
    mac_address: str
    type: str


class TimelineEventModel(IndicatorMixin):
    """Attack timeline event"""
    timestamp: str
    event_type: str
    component: str
    event: str


class CryptoMaterialModel(IndicatorMixin):
    """Cryptographic material detection"""
    key_type: str
    location: str
    value: str


# ==========================================================
# ANALYSIS RESULT
# ==========================================================

class AnalysisResult(BaseModel):
    status: AnalysisStatus
    metadata: AnalysisMetadata

    processes: List[ProcessModel] = Field(default_factory=list)
    network_connections: List[NetworkConnectionModel] = Field(default_factory=list)
    dlls: List[DLLModel] = Field(default_factory=list)
    # البيانات العميقة (Deep Artifacts) - تملأ فقط في تحليل Raw
    services: List[ServiceModel] = Field(default_factory=list)
    registry_keys: List[RegistryKeyModel] = Field(default_factory=list)
    autoruns: List[Dict[str, Any]] = Field(default_factory=list)
    handles: List[Dict[str, Any]] = Field(default_factory=list)

    entropy_regions: List[EntropyRegionModel] = Field(default_factory=list)
    suspicious_strings: List[SuspiciousStringModel] = Field(default_factory=list)

    # Advanced indicators
    process_anomalies: List[ProcessAnomalyModel] = Field(default_factory=list)
    powershell_threats: List[PowerShellThreatModel] = Field(default_factory=list)
    injection_indicators: List[InjectionIndicatorModel] = Field(default_factory=list)
    ransomware_indicators: List[RansomwareIndicatorModel] = Field(default_factory=list)
    rootkit_indicators: List[RootkitIndicatorModel] = Field(default_factory=list)
    c2_indicators: List[C2IndicatorModel] = Field(default_factory=list)
    fileless_indicators: List[FilelessIndicatorModel] = Field(default_factory=list)
    handle_indicators: List[HandleIndicatorModel] = Field(default_factory=list)
    masquerading_indicators: List[MasqueradingIndicatorModel] = Field(default_factory=list)
    persistence_indicators: List[PersistenceIndicatorModel] = Field(default_factory=list)
    defense_evasion_indicators: List[DefenseEvasionIndicatorModel] = Field(default_factory=list)
    lateral_movement_indicators: List[LateralMovementIndicatorModel] = Field(default_factory=list)
    privilege_escalation_indicators: List[PrivilegeEscalationIndicatorModel] = Field(default_factory=list)
    exfiltration_indicators: List[ExfiltrationIndicatorModel] = Field(default_factory=list)
    
    # New Phase 2 fields
    # Using Dict for flexibility with raw extraction data
    vad_regions: List[Dict[str, Any]] = Field(default_factory=list)
    threads: List[Dict[str, Any]] = Field(default_factory=list)
    hidden_processes: List[HiddenProcessModel] = Field(default_factory=list)
    ssdt_entries: List[SSDTEntryModel] = Field(default_factory=list)
    kernel_timers: List[KernelTimerModel] = Field(default_factory=list)
    drivers: List[DriverModel] = Field(default_factory=list)
    pool_tags: List[PoolTagModel] = Field(default_factory=list)
    scheduled_tasks: List[ScheduledTaskModel] = Field(default_factory=list)
    wmi_subscriptions: List[WMISubscriptionModel] = Field(default_factory=list)
    network_sockets: List[NetworkSocketModel] = Field(default_factory=list)
    dns_cache: List[DNSCacheModel] = Field(default_factory=list)
    arp_cache: List[ARPCacheModel] = Field(default_factory=list)
    environment_variables: Optional[Union[List[EnvironmentVariableModel], Dict[str, str]]] = Field(default_factory=list)
    timeline_events: List[Dict[str, Any]] = Field(default_factory=list)
    crypto_materials: List[Dict[str, Any]] = Field(default_factory=list)
    shimcache: List[Dict[str, Any]] = Field(default_factory=list)
    userassist: List[Dict[str, Any]] = Field(default_factory=list)
    modules: List[Dict[str, Any]] = Field(default_factory=list)
    callbacks: List[Dict[str, Any]] = Field(default_factory=list)
    
    # Deep Forensics Raw Data (For Manual Investigation)
    timeline: List[Dict[str, Any]] = Field(default_factory=list)
    privileges: List[Dict[str, Any]] = Field(default_factory=list)
    mft: List[Dict[str, Any]] = Field(default_factory=list)
    idt: List[Dict[str, Any]] = Field(default_factory=list)
    gdt: List[Dict[str, Any]] = Field(default_factory=list)

    # New Volatility plugins
    modscan: List[Dict[str, Any]] = Field(default_factory=list)
    filescan: List[Dict[str, Any]] = Field(default_factory=list)
    yarascan: List[Dict[str, Any]] = Field(default_factory=list)
    mbrscan: List[Dict[str, Any]] = Field(default_factory=list)

    threat_summary: ThreatSummary

    @field_validator('environment_variables', mode='before')
    @classmethod
    def parse_env_vars(cls, v):
        # إذا كانت البيانات قاموساً (كما يرسلها الـ Agent)، قم بتحويلها لقائمة
        if isinstance(v, dict):
            return [{"key": k, "value": str(val)} for k, val in v.items()]
        return v


# ═══════════════════════════════════════════════════════════════════
# ENHANCED NETWORK CONNECTION MODEL
# ═══════════════════════════════════════════════════════════════════

class EnhancedNetworkConnectionModel(IndicatorMixin):
    """Enhanced network connection with behavioral analysis"""
    pid: int
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    protocol: str
    state: Optional[str] = None
    create_time: Optional[datetime] = None
    process_name: Optional[str] = None
    # New fields for behavioral analysis
    bytes_sent: Optional[int] = None
    bytes_received: Optional[int] = None
    packets_sent: Optional[int] = None
    packets_received: Optional[int] = None
    duration_seconds: Optional[int] = None
    connection_pattern: Optional[Dict[str, float]] = None  # For beaconing detection


# ═══════════════════════════════════════════════════════════════════
# ENHANCED PROCESS MODEL
# ═══════════════════════════════════════════════════════════════════

class EnhancedProcessModel(IndicatorMixin):
    """Enhanced process model with deep memory analysis"""
    pid: int
    name: str
    ppid: Optional[int] = None
    path: Optional[str] = None
    command_line: Optional[str] = None
    create_time: Optional[datetime] = None
    exit_time: Optional[datetime] = None
    user: Optional[str] = None
    integrity_level: Optional[str] = None
    # Memory info
    private_bytes: Optional[int] = None
    working_set: Optional[int] = None
    virtual_size: Optional[int] = None
    # VAD regions
    vad_regions: List[VADRegionModel] = Field(default_factory=list)
    # Threads
    threads: List[ThreadInfoModel] = Field(default_factory=list)
    # Environment variables
    env_vars: Dict[str, str] = Field(default_factory=dict)
    # Relations
    handles: List[HandleModel] = Field(default_factory=list)
    # Hidden status
    is_hidden: bool = False
    # PEB info
    peb: Optional[Dict[str, Any]] = None


# ═══════════════════════════════════════════════════════════════════
# ENHANCED DLL MODEL
# ═══════════════════════════════════════════════════════════════════

class EnhancedDLLModel(IndicatorMixin):
    """Enhanced DLL model with IAT analysis"""
    pid: int
    dll_name: str
    path: Optional[str] = None
    base_address: Optional[str] = None
    size: Optional[int] = None
    load_time: Optional[datetime] = None
    is_unsigned: bool = False
    # IAT hooks detection
    imports: Optional[Dict[str, Any]] = None
    is_hooked: bool = False


# ═══════════════════════════════════════════════════════════════════
# CRYPTO MATERIAL MODEL
# ═══════════════════════════════════════════════════════════════════

class CryptoMaterialModel(IndicatorMixin):
    """Cryptographic material found in memory"""
    material_type: str  # RSA_PRIVATE_KEY, AES_KEY, PASSWORD, etc.
    pid: Optional[int] = None
    process_name: Optional[str] = None
    address: Optional[str] = None
    key_size: Optional[int] = None
    description: Optional[str] = None


# ═══════════════════════════════════════════════════════════════════
# ENHANCED ANALYSIS RESULT
# ═══════════════════════════════════════════════════════════════════

class EnhancedAnalysisResult(AnalysisResult):
    """Enhanced analysis result with all new data types"""
    # New artifact types
    vad_regions: List[VADRegionModel] = Field(default_factory=list)
    threads: List[ThreadInfoModel] = Field(default_factory=list)
    hidden_processes: List[HiddenProcessModel] = Field(default_factory=list)
    ssdt_entries: List[SSDTEntryModel] = Field(default_factory=list)
    kernel_timers: List[KernelTimerModel] = Field(default_factory=list)
    drivers: List[DriverModel] = Field(default_factory=list)
    pool_tags: List[PoolTagModel] = Field(default_factory=list)
    scheduled_tasks: List[ScheduledTaskModel] = Field(default_factory=list)
    wmi_subscriptions: List[WMISubscriptionModel] = Field(default_factory=list)
    network_sockets: List[NetworkSocketModel] = Field(default_factory=list)
    dns_cache: List[DNSCacheModel] = Field(default_factory=list)
    arp_cache: List[ARPCacheModel] = Field(default_factory=list)
    timeline: List[TimelineEventModel] = Field(default_factory=list)
    crypto_materials: List[CryptoMaterialModel] = Field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════
# ENHANCED METADATA
# ═══════════════════════════════════════════════════════════════════

class EnhancedAnalysisMetadata(AnalysisMetadata):
    """Enhanced metadata with new counts"""
    total_vad_regions: int = 0
    total_threads: int = 0
    total_hidden_processes: int = 0
    total_drivers: int = 0
    total_pool_tags: int = 0
    total_scheduled_tasks: int = 0
    total_wmi_subscriptions: int = 0
    total_network_sockets: int = 0
    total_dns_cache: int = 0
    total_arp_cache: int = 0
    total_timeline_events: int = 0
    total_crypto_materials: int = 0


# ═══════════════════════════════════════════════════════════════════
# ERROR RESPONSE
# ═══════════════════════════════════════════════════════════════════

class ErrorResponse(BaseModel):
    status: AnalysisStatus = AnalysisStatus.FAILED
    error_code: ErrorCode
    message: str
    details: Optional[Dict[str, Any]] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)