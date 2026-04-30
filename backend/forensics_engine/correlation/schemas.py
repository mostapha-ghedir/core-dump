from pydantic import BaseModel, ConfigDict
from typing import List, Optional
from enum import Enum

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

# --- Input Schemas (البيانات الخام القادمة من المحلل) ---
class RawAction(BaseModel):
    type: str  # e.g., 'file_write', 'net_conn', 'registry_set', 'process_create'
    target: str # path, ip:port, registry key
    detail: Optional[str] = ""

class RawProcess(BaseModel):
    pid: int
    ppid: int = 0
    name: str = "Unknown"
    path: Optional[str] = ""
    cmdline: Optional[str] = ""
    command_line: Optional[str] = None  # Alias for cmdline from some JSON sources
    actions: List[RawAction] = []
    memory_scan_result: List[str] = [] # e.g., ["Found Metasploit payload", "RWX page found"]

    model_config = ConfigDict(extra="ignore")

class RawDump(BaseModel):
    processes: List[RawProcess]
    network_connections: List[dict] = []
    handles: List[dict] = []
    suspicious_strings: List[dict] = []
    crypto_materials: List[dict] = []
    
    # قوائم الكشف المتقدمة من Analyzer Result
    handle_indicators: List[dict] = []
    credential_indicators: List[dict] = []
    rootkit_indicators: List[dict] = []
    masquerading_indicators: List[dict] = []
    injection_indicators: List[dict] = []
    c2_indicators: List[dict] = []
    persistence_indicators: List[dict] = []
    powershell_threats: List[dict] = []
    ransomware_indicators: List[dict] = []
    process_anomalies: List[dict] = []
    hidden_processes: List[dict] = []
    yarascan: List[dict] = []
    defense_evasion_indicators: List[dict] = []
    lateral_movement_indicators: List[dict] = []
    privilege_escalation_indicators: List[dict] = []
    exfiltration_indicators: List[dict] = []
    timeline_events: List[dict] = []

    model_config = ConfigDict(extra="ignore")

# --- Output Schemas (متوافق مع frontend/correlation.html) ---
class ProcessInfo(BaseModel):
    pid: int
    name: str
    path: str
    cmdline: Optional[str] = None

class Indicator(BaseModel):
    type: str
    desc: str
    sev: str   # 'critical', 'high', 'medium', 'low'

class StoryStep(BaseModel):
    icon: str
    label: str
    text: str
    type: str  # must match CSS: 'proc', 'c2', 'inject', 'crypto', 'shadow', 'ransom', 'spawn', 'net'

class AttackChain(BaseModel):
    id: str
    category: str  # 'ransomware', 'c2_implant', 'code_injection'
    confidence: str # 'confirmed', 'high'
    score: float
    process: ProcessInfo
    spawned_by: Optional[ProcessInfo] = None
    spawned_note: str
    indicators: List[Indicator]
    techniques: List[str]
    tactics: List[str]
    rec: str
    conclusion: str
    story: List[StoryStep]

class Verdict(BaseModel):
    name: str
    confidence: int
    color: str

class TreeNode(BaseModel):
    name: str
    color: str
    children: List['TreeNode'] = []

class StatsItem(BaseModel):
    name: str
    val: int
    color: str

class GlobalStats(BaseModel):
    mitre: List[StatsItem]
    severity: List[StatsItem]
    conf_confirmed: int
    conf_probable: int
    max_score: float

class CorrelationResult(BaseModel):
    score: float
    verdict: Verdict
    chains: List[AttackChain]
    tree: Optional[TreeNode] = None
    stats: Optional[GlobalStats] = None

# Required for recursive model reference
TreeNode.model_rebuild()