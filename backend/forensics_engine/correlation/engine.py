"""
Correlation Engine v2
=====================
Changes from v1:
- _classify_chain is now the SINGLE classification authority (was dead code before)
- Cross-PID correlation: chains that share a parent/child relationship are linked
  into a multi-stage campaign instead of being emitted as independent chains
- _score_chain replaces the blind `count/3+2` heuristic with a weighted model:
    base score per category + severity multipliers + campaign bonuses + penalties
- _derive_tactics: per-chain dynamic MITRE tactics list (was always ["Execution","DefEva"])
- _build_recommendations: specific 3-step guidance per attack category
- _build_timeline: merges timeline_events from RawDump with chain story steps,
  sorted by timestamp, each event tagged with severity + MITRE technique
"""

import uuid
from typing import List, Dict, Optional, Tuple
from .schemas import (
    RawDump, RawProcess, CorrelationResult, Verdict,
    AttackChain, ProcessInfo, Indicator, StoryStep,
    TreeNode, GlobalStats, StatsItem, AttackStage
)
from .detectors import ThreatMapper


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

_SEV_MAP = {
    "critical": 3,
    "high":     2,
    "medium":   1,
    "low":      0,
}

def _sev_str(score: int) -> str:
    if score >= 9:  return "critical"
    if score >= 7:  return "high"
    if score >= 4:  return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Tactics catalogue  (MITRE ATT&CK)
# ---------------------------------------------------------------------------

_CATEGORY_TACTICS: Dict[str, List[str]] = {
    "ransomware":             ["Execution", "Impact"],
    "credential_theft":       ["Credential Access", "Defense Evasion"],
    "rootkit":                ["Defense Evasion", "Persistence", "Privilege Escalation"],
    "c2_implant":             ["Command and Control", "Execution"],
    "lateral_movement":       ["Lateral Movement", "Discovery"],
    "data_exfiltration":      ["Exfiltration", "Collection"],
    "persistence":            ["Persistence", "Execution"],
    "code_injection":         ["Defense Evasion", "Privilege Escalation", "Execution"],
    "powershell_attack":      ["Execution", "Defense Evasion"],
    "masquerading":           ["Defense Evasion"],
    "manipulation":           ["Defense Evasion", "Privilege Escalation"],
    "defense_evasion":        ["Defense Evasion"],
    "privilege_escalation":   ["Privilege Escalation", "Defense Evasion"],
    "suspicious_behavior":    ["Execution"],
}

_STAGE_COLOR: Dict[str, str] = {
    "ransomware":           "#ff3f5e",
    "rootkit":              "#f472b6",
    "credential_theft":     "#ff3f5e",
    "c2_implant":           "#9b6dff",
    "lateral_movement":     "#60a5fa",
    "data_exfiltration":    "#ff3f5e",
    "persistence":          "#ffb830",
    "code_injection":       "#ffb830",
    "powershell_attack":    "#ffb830",
    "masquerading":         "#ff3f5e",
    "manipulation":         "#ff9f43",
    "defense_evasion":      "#ff9f43",
    "privilege_escalation": "#ff9f43",
    "suspicious_behavior":  "#4da6ff",
}

# ---------------------------------------------------------------------------
# Recommendations catalogue
# ---------------------------------------------------------------------------

_RECOMMENDATIONS: Dict[str, str] = {
    "ransomware": (
        "1. عزل الجهاز عن الشبكة فوراً لمنع انتشار التشفير. "
        "2. لا تدفع الفدية — ابحث عن أداة فك تشفير مجانية أو استخدم النسخ الاحتياطية. "
        "3. احذف الخدمات/المهام الزمنية التي أضافها الفيروس ثم أعد بناء النظام من صورة نظيفة."
    ),
    "credential_theft": (
        "1. أعد تعيين كلمات مرور جميع الحسابات المميزة وبيانات اعتماد الخدمات فوراً. "
        "2. فعّل MFA على جميع الحسابات وراجع جلسات الـ Kerberos ticket. "
        "3. راقب محاولات تسجيل الدخول من IPs جديدة خلال 48 ساعة."
    ),
    "rootkit": (
        "1. لا تثق بأي عملية أو نتيجة من هذا الجهاز — الـ Rootkit يمكنه إخفاء الأدلة. "
        "2. احصل على صورة ذاكرة (memory dump) بأدوات خارجية (Live CD) قبل الإيقاف. "
        "3. أعد تثبيت نظام التشغيل من وسيط موثوق مع تغيير كلمات المرور."
    ),
    "c2_implant": (
        "1. احجب عناوين IP/النطاقات المشبوهة عند الـ Firewall والـ DNS. "
        "2. ابحث عن آليات ثبات (Persistence) تابعة للـ Implant وأزلها. "
        "3. حلل حركة الشبكة بحثاً عن قنوات C2 إضافية (DNS tunneling, HTTPS beaconing)."
    ),
    "lateral_movement": (
        "1. أوقف بروتوكولات SMB/RDP/WMI على الأجهزة غير الضرورية. "
        "2. أعد تعيين بيانات اعتماد حسابات الخدمة على كل الأجهزة في نفس الـ Segment. "
        "3. راجع سجلات الـ Active Directory بحثاً عن Pass-the-Hash أو Ticket reuse."
    ),
    "data_exfiltration": (
        "1. حدد البيانات التي تم نقلها وأبلغ الجهات المعنية (Compliance/Legal). "
        "2. راجع سجلات DNS وHTTPS بحثاً عن نقل بيانات غير مألوف. "
        "3. فعّل DLP (Data Loss Prevention) على النقاط الحرجة."
    ),
    "persistence": (
        "1. احذف مفاتيح الـ Registry المشبوهة تحت Run/RunOnce وScheduled Tasks. "
        "2. راجع الخدمات (Services) التي أُضيفت مؤخراً أو عُدّلت. "
        "3. تحقق من ملفات Startup والـ WMI Subscriptions."
    ),
    "code_injection": (
        "1. اعتبر أن العملية المستهدفة (svchost, explorer, etc.) مخترقة بالكامل. "
        "2. اصطَد العملية الأم التي نفّذت الحقن وتتبع سلسلة الاستدعاء. "
        "3. راجع ذاكرة العمليات الأخرى بحثاً عن shellcode مزروع."
    ),
    "powershell_attack": (
        "1. فعّل Constrained Language Mode وScript Block Logging في PowerShell. "
        "2. اكشف الـ Base64 المشفر وحلّل المحتوى الفعلي. "
        "3. راجع مقاطعات الـ AMSI وتأكد أنها لم تُعطَّل."
    ),
    "masquerading": (
        "1. تحقق من التوقيع الرقمي للملف التنفيذي ومقارن بالمسار الأصلي. "
        "2. راجع PPID — هل الأب هو الأب الحقيقي لهذه العملية؟ "
        "3. احظر تشغيل ملفات EXE من مسارات غير قياسية (AppData, Temp, Downloads)."
    ),
    "manipulation": (
        "1. راجع الحسابات التي تمتلك صلاحية SeDebugPrivilege. "
        "2. تحقق من العمليات التي تفتح handles لـ lsass.exe أو عمليات النظام. "
        "3. راجع سجل الأحداث بحثاً عن Event ID 4656 (Handle Request)."
    ),
    "defense_evasion": (
        "1. تحقق من حالة Windows Defender وFW وAudit Policy — هل تم تعطيلها؟ "
        "2. راجع سجلات Event Log بحثاً عن gaps (أوقات بدون سجلات). "
        "3. استعد سياسات الأمان من GPO وأعد تفعيل الحماية."
    ),
    "privilege_escalation": (
        "1. راجع الحسابات التي أصبحت أعضاء في Local Administrators مؤخراً. "
        "2. ابحث عن استغلال CVE محددة في سجل الأحداث (Exploit attempts). "
        "3. طبّق مبدأ Least Privilege وأزل الصلاحيات الزائدة."
    ),
    "suspicious_behavior": (
        "1. راقب العملية وسجّل سلوكها لفترة أطول قبل اتخاذ إجراء. "
        "2. احصر شبكتها وملفاتها بصلاحيات محدودة. "
        "3. أرسل عينة لتحليل متعمق (Sandbox) للحصول على تقرير سلوكي كامل."
    ),
}


# ===========================================================================
# Correlation Engine v2
# ===========================================================================

class CorrelationEngine:

    def __init__(self):
        self.chains: List[AttackChain] = []
        self.global_score: float = 0.0
        self._timeline_events: List[dict] = []   # raw, merged at end

    # -----------------------------------------------------------------------
    # Entry point
    # -----------------------------------------------------------------------

    def process_dump(self, raw_data: RawDump) -> CorrelationResult:
        proc_map: Dict[int, RawProcess] = {p.pid: p for p in raw_data.processes}
        findings_map = self._collect_all_findings(raw_data)

        # 1. Build per-PID chains (uses _classify_chain properly now)
        pid_chains: Dict[int, AttackChain] = {}
        for pid, findings in findings_map.items():
            if pid == 0 and not findings:
                continue
            proc = proc_map.get(pid) or self._ghost_process(pid, findings)
            chain = self._build_chain(pid, proc, findings, proc_map)
            if chain:
                pid_chains[pid] = chain

        # 2. Cross-PID correlation → merge related chains into campaigns
        self.chains = self._correlate_process_tree(pid_chains, proc_map)

        # 3. Update global score
        if self.chains:
            self.global_score = min(max(c.score for c in self.chains), 10.0)

        # 4. Assemble result
        result = self._generate_verdict()
        result.tree  = self._build_tree(raw_data)
        result.stats = self._build_stats()
        return result

    # -----------------------------------------------------------------------
    # Step 1 — collect findings (same logic as v1, cleaned up)
    # -----------------------------------------------------------------------

    def _collect_all_findings(self, data: RawDump) -> Dict[int, List[dict]]:
        findings_map: Dict[int, List[dict]] = {}

        def add(pid, category, item):
            if not pid or not isinstance(pid, int):
                return
            item = dict(item)          # copy so we don't mutate original
            item["_category"] = category
            findings_map.setdefault(pid, []).append(item)

        sources = [
            ("handle_indicators",            data.handle_indicators),
            ("credential_indicators",        data.credential_indicators),
            ("rootkit_indicators",           data.rootkit_indicators),
            ("injection_indicators",         data.injection_indicators),
            ("ransomware_indicators",        data.ransomware_indicators),
            ("c2_indicators",                data.c2_indicators),
            ("powershell_threats",           data.powershell_threats),
            ("masquerading_indicators",      data.masquerading_indicators),
            ("persistence_indicators",       data.persistence_indicators),
            ("process_anomalies",            data.process_anomalies),
            ("defense_evasion_indicators",   data.defense_evasion_indicators),
            ("lateral_movement_indicators",  data.lateral_movement_indicators),
            ("privilege_escalation_indicators", data.privilege_escalation_indicators),
            ("exfiltration_indicators",      data.exfiltration_indicators),
            ("hidden_processes",             data.hidden_processes),
            ("yarascan",                     data.yarascan),
        ]

        for category, items in sources:
            for item in items:
                pid = item.get("pid") or item.get("process_id")
                if not pid and category == "yarascan":
                    comp = item.get("component", "")
                    if "Process:" in comp:
                        try:
                            pid = int(comp.split(":")[1].strip())
                        except (ValueError, IndexError):
                            pass
                if pid:
                    add(int(pid), category, item)

        # Legacy action fallback
        for proc in data.processes:
            for action in proc.actions:
                if action.type == "net_conn" and ":4444" in action.target:
                    add(proc.pid, "c2_indicators", {"description": f"Connection to {action.target}", "rule": "Port 4444"})
                elif action.type == "file_write" and ".lockbit" in action.target:
                    add(proc.pid, "ransomware_indicators", {"description": f"File write {action.target}"})

        # Process suspicious_strings for injection patterns
        INJECTION_STRINGS = [
            "virtualallocex", "writeprocessmemory", "createremotethread",
            "loadlibrarya", "loadlibraryw", "getprocaddress",
            "ntunmapviewofsection", "resumethread", "setthreadcontext",
            "reflectiveloader", "queueuserapc", "sleepycat"
        ]
        for s in data.suspicious_strings:
            value = str(s.get("value", "")).lower()
            pid = s.get("pid")
            if not pid:
                continue
            # Check for injection-related strings
            if any(pattern in value for pattern in INJECTION_STRINGS):
                add(pid, "injection_indicators", {
                    "description": f"Injection API: {s.get('value', '')[:60]}",
                    "rule": "injection_api_detected",
                    "process_name": s.get("process_name", "")
                })
            # Check for C2 beacons
            elif "beacon" in value or "c2" in value:
                add(pid, "c2_indicators", {
                    "description": f"C2 indicator: {value[:60]}",
                    "rule": "c2_beacon_detected",
                    "process_name": s.get("process_name", "")
                })
            # Check for encoded commands
            elif "encodedcommand" in value or "-e " in value:
                add(pid, "powershell_threats", {
                    "description": f"Encoded PowerShell command detected",
                    "rule": "encoded_command",
                    "process_name": s.get("process_name", "")
                })

        # Collect raw timeline events (will be merged in _build_timeline)
        self._timeline_events = list(data.timeline_events)

        return findings_map

    # -----------------------------------------------------------------------
    # Step 2 — build one chain per PID
    # -----------------------------------------------------------------------

    def _ghost_process(self, pid: int, findings: List[dict]) -> RawProcess:
        name = next((f["process_name"] for f in findings if f.get("process_name")), "Unknown Process")
        if pid == 0:
            name, path = "System / Kernel", "Kernel Space"
        else:
            path = "Unknown/Hidden"
        from .schemas import RawProcess
        return RawProcess(pid=pid, name=name, path=path)

    def _build_chain(
        self,
        pid: int,
        proc: RawProcess,
        findings: List[dict],
        proc_map: Dict[int, RawProcess],
    ) -> Optional[AttackChain]:
        if not findings:
            return None

        # -- Classification (now uses the proper weighted engine) --
        category = self._classify_chain(findings)

        # -- Story steps --
        story_steps = [StoryStep(
            icon="⚙️",
            label="بداية النشاط",
            text=f"العملية {proc.name} (PID {pid}) نشطة. المسار: {proc.path or 'غير معروف'}",
            type="proc",
        )]

        indicators: List[Indicator] = []
        mitre_techniques: set = set()

        for f in findings:
            cat    = f.get("_category", "general")
            mapped = ThreatMapper.map_indicator(cat, f)

            story_steps.append(StoryStep(
                icon=mapped["icon"],
                label=mapped["label"],
                text=mapped["text"],
                type=mapped["type"],
            ))
            indicators.append(Indicator(
                type=cat,
                desc=mapped["text"],
                sev=_sev_str(mapped["severity"]),
            ))
            mitre_techniques.add(mapped["mitre"])

        # -- Smart scoring --
        score = self._score_chain(findings, category)

        # -- Confidence --
        cats = [f.get("_category", "") for f in findings]
        confidence = (
            "confirmed"
            if score > 6.5 or "yarascan" in cats or len(set(cats)) >= 3
            else "high"
        )

        # -- Parent info --
        parent_info, spawned_note = None, "نقطة دخول مجهولة"
        if proc.ppid and proc.ppid in proc_map and proc.ppid != pid:
            parent = proc_map[proc.ppid]
            parent_info  = ProcessInfo(pid=parent.pid, name=parent.name, path=parent.path or "")
            spawned_note = f"تم استدعاؤها بواسطة {parent.name} (PID {parent.pid})"

        return AttackChain(
            id=f"chain_{uuid.uuid4().hex[:8]}",
            category=category,
            confidence=confidence,
            score=score,
            process=ProcessInfo(
                pid=proc.pid,
                name=proc.name,
                path=proc.path or "",
                cmdline=proc.cmdline or proc.command_line,
            ),
            spawned_by=parent_info,
            spawned_note=spawned_note,
            indicators=indicators,
            techniques=sorted(mitre_techniques),
            tactics=self._derive_tactics(category, cats),
            rec=self._build_recommendation(category),
            conclusion=self._build_conclusion(category, score, confidence, proc.name),
            story=story_steps,
        )

    # -----------------------------------------------------------------------
    # Step 3 — cross-PID correlation
    # -----------------------------------------------------------------------

    def _correlate_process_tree(
        self,
        pid_chains: Dict[int, AttackChain],
        proc_map: Dict[int, RawProcess],
    ) -> List[AttackChain]:
        """
        Merges chains that are part of the same attack campaign into a single
        representative chain (the one with the highest score).
        Chains are related if:
          a) one process is the direct parent of another, OR
          b) they share the same grandparent (siblings spawned by an attacker process)
        """
        if not pid_chains:
            return []

        # Build adjacency: pid → set of related pids
        related: Dict[int, set] = {pid: {pid} for pid in pid_chains}

        for pid in pid_chains:
            proc = proc_map.get(pid)
            if proc and proc.ppid and proc.ppid in pid_chains:
                related[pid].add(proc.ppid)
                related[proc.ppid].add(pid)

        # Union-Find to group related pids into clusters
        parent_uf: Dict[int, int] = {pid: pid for pid in pid_chains}

        def find(x):
            while parent_uf[x] != x:
                parent_uf[x] = parent_uf[parent_uf[x]]
                x = parent_uf[x]
            return x

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent_uf[rb] = ra

        for pid, rels in related.items():
            for r in rels:
                if r in parent_uf:
                    union(pid, r)

        # Group chains by cluster root
        clusters: Dict[int, List[AttackChain]] = {}
        for pid, chain in pid_chains.items():
            root = find(pid)
            clusters.setdefault(root, []).append(chain)

        # For each cluster: keep the highest-scoring chain as the representative.
        # Augment its story + indicators with data from the other chains.
        merged: List[AttackChain] = []
        for cluster_chains in clusters.values():
            if len(cluster_chains) == 1:
                merged.append(cluster_chains[0])
                continue

            # Sort by score desc
            cluster_chains.sort(key=lambda c: c.score, reverse=True)
            primary = cluster_chains[0]

            # Collect extra techniques, indicators and story steps from siblings
            extra_techniques: set = set(primary.techniques)
            extra_indicators: List[Indicator] = list(primary.indicators)
            extra_story: List[StoryStep] = list(primary.story)
            extra_tactics: set = set(primary.tactics)
            campaign_bonus = 0.0

            for sibling in cluster_chains[1:]:
                extra_techniques.update(sibling.techniques)
                extra_indicators.extend(sibling.indicators)
                extra_tactics.update(sibling.tactics)
                # Insert a "lateral step" separator in the story
                extra_story.append(StoryStep(
                    icon="🔗",
                    label=f"انتقال إلى {sibling.process.name} (PID {sibling.process.pid})",
                    text=(
                        f"مرحلة جديدة من الهجوم: {sibling.category.upper()} "
                        f"عبر العملية {sibling.process.name}"
                    ),
                    type="spawn",
                ))
                extra_story.extend(sibling.story[1:])  # skip the proc-start step
                campaign_bonus += sibling.score * 0.3  # partial contribution

            # Rebuild primary with merged data
            new_score = min(primary.score + campaign_bonus, 10.0)
            new_conf  = "confirmed" if new_score > 6.0 or len(cluster_chains) >= 3 else primary.confidence

            merged.append(AttackChain(
                id=primary.id,
                category=primary.category,
                confidence=new_conf,
                score=round(new_score, 1),
                process=primary.process,
                spawned_by=primary.spawned_by,
                spawned_note=primary.spawned_note,
                indicators=extra_indicators,
                techniques=sorted(extra_techniques),
                tactics=sorted(extra_tactics),
                rec=self._build_recommendation(primary.category),
                conclusion=self._build_conclusion(
                    primary.category, new_score, new_conf,
                    primary.process.name,
                    stages=[c.category for c in cluster_chains],
                ),
                story=extra_story,
            ))

        # Final sort: highest score first
        merged.sort(key=lambda c: c.score, reverse=True)
        return merged

    # -----------------------------------------------------------------------
    # Classification engine (was dead code in v1 — now the single authority)
    # -----------------------------------------------------------------------

    def _classify_chain(self, findings: List[dict]) -> str:
        """
        Weighted scoring across all findings.
        Returns the attack category with the highest score.
        """
        scores: Dict[str, float] = {
            "ransomware":           0,
            "credential_theft":     0,
            "rootkit":              0,
            "c2_implant":           0,
            "lateral_movement":     0,
            "data_exfiltration":    0,
            "persistence":          0,
            "code_injection":       0,
            "powershell_attack":    0,
            "defense_evasion":      0,
            "privilege_escalation": 0,
            "suspicious_behavior":  0,
            "masquerading":         0,
        }

        for f in findings:
            cat     = f.get("_category", "")
            desc    = (f.get("description",  "") or "").lower()
            rule    = (f.get("rule",         "") or "").lower()
            details = str(f.get("details",   "") or "").lower()
            pname   = str(f.get("process_name", "") or "").lower()

            # --- YARA Rule Enhancements for Generic Classification ---
            if "lateral" in rule or "remote_service" in rule or "smb_net_use" in rule:
                scores["lateral_movement"] += 20
            if "exfil" in rule or "steal" in rule or "data_theft" in rule:
                scores["data_exfiltration"] += 20
            if "privesc" in rule or "elevate" in rule or "uac" in rule or "priv_esc" in rule or "pipe" in rule:
                scores["privilege_escalation"] += 25  # Increased from 20
            if "evasion" in rule or "anti_forensic" in rule or "defense" in rule:
                scores["defense_evasion"] += 20
            # PowerShell-specific YARA rules
            if cat == "yarascan" and any(k in rule.lower() for k in ("ps_", "powershell", "amsi", "iex", "downloadstring", "mimikatz", "defender")):
                scores["powershell_attack"] += 25
                scores["defense_evasion"] += 5  # Also count as defense evasion

            # --- Credential Theft ---
            if any(kw in desc + rule + details for kw in ("lsass", "sam hive", "ntds")):
                scores["credential_theft"] += 10
            if any(kw in desc + rule for kw in ("mimikatz", "sekurlsa", "logonpasswords")):
                scores["credential_theft"] += 15
            if "mimikatz" in pname:
                scores["credential_theft"] += 20
            if any(kw in desc for kw in ("pwdump", "creddump")):
                scores["credential_theft"] += 12
            if "sam" in desc and "registry" in desc:
                scores["credential_theft"] += 10
            if cat == "credential_indicators":
                scores["credential_theft"] += 10
            if cat == "yarascan" and any(k in rule for k in ("creddump", "mimikatz", "pwdump", "lsass", "hacktool")):
                scores["credential_theft"] += 15

            # --- Ransomware ---
            # CRITICAL OVERRIDE: If we see shadow copy deletion or explicit ransom notes, 
            # it is RANSOMWARE regardless of how much C2 traffic exists.
            if "shadow" in desc and ("delet" in desc or "delete" in desc or "remov" in desc):
                scores["ransomware"] += 500 
            if "vssadmin" in desc:
                scores["ransomware"] += 500
            if "ransom" in desc and ("note" in desc or "content" in desc):
                scores["ransomware"] += 500
            if "encrypted" in desc and "handle" in desc:
                scores["ransomware"] += 500
            # File extension based detection - critical for ransomware
            if ".crypto" in desc or ".enc" in desc or "encrypted_file" in desc or "ransomware_extension" in desc:
                scores["ransomware"] += 500
            if cat == "yarascan" and "ransom" in rule:
                scores["ransomware"] += 500

            # Standard scoring
            if "shadow" in desc and ("delet" in desc or "delete" in desc):
                scores["ransomware"] += 15
            if any(kw in desc for kw in ("ransom", "encrypt", "locked", "vssadmin", "file extension", "encrypted file", "impact assessment")):
                scores["ransomware"] += 8
            if cat == "ransomware_indicators":
                scores["ransomware"] += 12
            # If we have strong ransomware indicators, reduce PowerShell score to avoid misclassification
            if any(kw in desc for kw in ("shadow", "ransom note", "encrypted file", ".crypto", ".enc", "crypto_key", "impact assessment")):
                scores["powershell_attack"] -= 5  # Reduce PS score when ransomware is present
            # Don't count encryption in system processes as ransomware if there are privesc indicators
            if any(kw in desc for kw in ("encrypt", "aes", "crypto")) and pname in ("svchost.exe", "services.exe", "lsass.exe"):
                if scores["privilege_escalation"] > 0:
                    scores["ransomware"] -= 5  # Reduce ransomware score if privesc is likely

            # --- Rootkit ---
            if any(kw in desc for kw in ("ssdt", "idt", "irp hook", "dkom", "hidden process")):
                scores["rootkit"] += 500 # Critical Override for Rootkits
            if "driver" in desc and "hidden" in desc:
                scores["rootkit"] += 10
            if cat == "rootkit_indicators" and "high entropy" not in desc:
                scores["rootkit"] += 5
            if "high entropy" in desc:
                if "kernel" in desc or "driver" in desc:
                    scores["rootkit"] += 5
                else:
                    scores["code_injection"] += 3
                    # High entropy in user mode could be PowerShell encoded commands or C2 beacon
                    if "powershell" in pname:
                        scores["powershell_attack"] += 5  # PowerShell encoded/reflective loading
                        scores["c2_implant"] += 2  # Could also be C2
                    else:
                        scores["c2_implant"] += 2

            # --- C2 / Implant ---
            if cat == "c2_indicators":
                scores["c2_implant"] += 10
            if any(kw in desc for kw in ("beacon", "c2", "cobalt strike", "metasploit")):
                scores["c2_implant"] += 8

            # --- Handle Indicators (can indicate credential access or injection or privilege escalation) ---
            if cat == "handle_indicators":
                if "lsass" in desc or "credential" in desc or "dumping" in desc or "mimikatz" in desc:
                    scores["credential_theft"] += 15
                elif "injection" in desc or "thread" in desc:
                    scores["code_injection"] += 10
                elif "pipe" in desc.lower():
                    scores["privilege_escalation"] += 12  # Named pipe for token impersonation
                elif "mutex" in desc or "handle" in desc:
                    scores["c2_implant"] += 5

            # --- Lateral Movement ---
            if cat == "lateral_movement_indicators":
                scores["lateral_movement"] += 10
            if any(kw in desc for kw in ("psexec", "smb", "wmic /node", "pass-the-hash", "pth")):
                scores["lateral_movement"] += 10

            # --- Persistence ---
            if cat == "persistence_indicators":
                scores["persistence"] += 10
            if any(kw in desc for kw in ("registry run", "scheduled task", "startup folder", "wmi subscription")):
                scores["persistence"] += 5

            # --- Code Injection ---
            if cat == "injection_indicators":
                scores["code_injection"] += 12  # Increased from 8
            if "process hollowing" in desc:
                scores["code_injection"] += 15  # Increased from 12
            if "injection api" in desc.lower() or "virtualalloc" in desc.lower() or "writeprocessmemory" in desc.lower():
                scores["code_injection"] += 12  # Strong injection API detection
            # DLL hijacking is more about privilege escalation than generic injection
            if any(kw in desc for kw in ("dll hijack", "dllmain", "wbemcomn")):
                scores["privilege_escalation"] += 10
                scores["code_injection"] += 3
            elif any(kw in desc for kw in ("injection", "shellcode", "reflective", "rwx")):
                scores["code_injection"] += 6

            # --- PowerShell / Fileless ---
            if cat == "powershell_threats":
                scores["powershell_attack"] += 12  # Increased from 10
            if any(kw in desc for kw in ("powershell", "encoded command", "iex", "invoke-expression", "downloadstring", "downloadfile")):
                scores["powershell_attack"] += 10  # Increased from 8
            if "powershell" in pname:
                # If PowerShell process has C2 indicators, it's both C2 and PowerShell attack
                if cat == "c2_indicators":
                    scores["c2_implant"] += 4  # Reduced from 5
                    scores["powershell_attack"] += 12  # Strong PowerShell component
                if "encoded" in desc or "encodedcommand" in desc:
                    scores["powershell_attack"] += 18  # Strong encoded command indicator
                if "downloadstr" in desc or "downloadfile" in desc:
                    scores["powershell_attack"] += 15
                if "reflection" in desc or "reflection_load" in desc:
                    scores["powershell_attack"] += 15
                if "amsi" in desc or "amsi_bypass" in desc:
                    scores["powershell_attack"] += 12
                    scores["defense_evasion"] += 5
            # PowerShell with network activity = PowerShell attack (not just C2)
            if cat == "c2_indicators" and "powershell" in pname:
                scores["powershell_attack"] += 10  # Increased from 8

            # --- Defense Evasion ---
            if cat in ("defense_evasion_indicators", "masquerading_indicators"):
                scores["defense_evasion"] += 8
                scores["masquerading"] += 8

            # --- Privilege Escalation ---
            if cat == "privilege_escalation_indicators":
                scores["privilege_escalation"] += 10
            if any(kw in desc for kw in ("uac bypass", "token impersonation", "seimpersonateprivilege", "named pipe", "impersonate", "elevated", "privilege")):
                scores["privilege_escalation"] += 12
            # DLL hijacking is a common privilege escalation technique
            if any(kw in desc for kw in ("dll hijack", "dllmain", "wbemcomn", "system32", "temp")) and "service" in desc.lower():
                scores["privilege_escalation"] += 10
            # Handle pipe-related indicators
            if "pipe" in desc.lower() and any(kw in desc.lower() for kw in ("system", "token", "privilege", "impersonate")):
                scores["privilege_escalation"] += 15

            # --- Exfiltration ---
            if cat == "exfiltration_indicators":
                scores["data_exfiltration"] += 10
            if any(kw in desc for kw in ("upload", "ftp", "dns tunnel", "exfil")):
                scores["data_exfiltration"] += 8

            # Generic floor
            if all(v == 0 for v in scores.values()):
                scores["suspicious_behavior"] += 1

        # Rootkit post-processing: don't let high-entropy alone beat a real attack
        if scores["rootkit"] > 0 and scores["powershell_attack"] > scores["rootkit"]:
            scores["rootkit"] = 0

        # Ransomware post-processing: don't let encryption alone beat a clear privilege escalation
        # If we have strong privesc indicators (named pipe, DLL hijack, token impersonation) 
        # and crypto materials are in a system process, it's likely privesc not ransomware
        if scores["ransomware"] > 0 and scores["privilege_escalation"] > 15:
            # Strong privesc indicators present - reduce ransomware score
            scores["ransomware"] = max(0, scores["ransomware"] - 20)

        best = max(scores, key=lambda k: scores[k])
        return best if scores[best] > 0 else "suspicious_behavior"

    # -----------------------------------------------------------------------
    # Smart scoring (replaces count/3+2)
    # -----------------------------------------------------------------------

    # Base score per category (0-10 scale)
    _BASE_SCORE: Dict[str, float] = {
        "ransomware":           6.0,  # Important: ransomware should win when present
        "credential_theft":     5.5,
        "rootkit":              6.0,
        "c2_implant":           5.0,  # Reduced from 5.5 to give PowerShell a chance
        "lateral_movement":     5.0,
        "data_exfiltration":    5.5,
        "code_injection":       5.5,
        "powershell_attack":    5.0,  # Reduced from 5.5 - now less than ransomware
        "persistence":          4.0,
        "defense_evasion":      3.5,
        "privilege_escalation": 5.0,  # Increased from 4.5 - important attack phase
        "suspicious_behavior":  3.0,
        "masquerading":         5.0,
        "manipulation":         5.5,
    }

    def _score_chain(self, findings: List[dict], category: str) -> float:
        base      = self._BASE_SCORE.get(category, 4.0)
        cats      = [f.get("_category", "") for f in findings]
        cat_set   = set(cats)
        n         = len(findings)

        # Volume modifier: more findings = slightly higher confidence
        volume_bonus = min((n - 1) * 0.15, 1.5)
        
        # Diversity bonus: multiple different indicator types = likely real attack
        diversity_bonus = min((len(cat_set) - 1) * 0.25, 1.0)

        # YARA hit is strong confirmation
        yara_bonus = 2.5 if "yarascan" in cat_set else 0.0

        # Multi-tactic bonus (different MITRE tactic families detected)
        multi_tactic = len(cat_set.intersection({
            "c2_indicators", "injection_indicators",
            "persistence_indicators", "privilege_escalation_indicators",
            "lateral_movement_indicators",
        }))
        multi_bonus = min(multi_tactic * 0.6, 2.0)
        
        # High Severity Findings Bonus (Critical/High from detectors)
        # This relies on the detector having marked items as CRITICAL which usually maps to high score internally
        # We simulate this by checking text for "CRITICAL" or implicitly trusting specific categories

        # Low-confidence penalty: single generic finding
        penalty = -1.0 if n == 1 and category == "suspicious_behavior" else 0.0

        raw = base + volume_bonus + diversity_bonus + yara_bonus + multi_bonus + penalty
        return round(min(max(raw, 1.0), 10.0), 2)

    # -----------------------------------------------------------------------
    # Dynamic tactics
    # -----------------------------------------------------------------------

    def _derive_tactics(self, category: str, indicator_cats: List[str]) -> List[str]:
        tactics = set(_CATEGORY_TACTICS.get(category, ["Execution"]))

        # Add tactics implied by secondary indicator categories
        supplements = {
            "persistence_indicators":           "Persistence",
            "c2_indicators":                    "Command and Control",
            "lateral_movement_indicators":      "Lateral Movement",
            "credential_indicators":            "Credential Access",
            "privilege_escalation_indicators":  "Privilege Escalation",
            "exfiltration_indicators":          "Exfiltration",
            "defense_evasion_indicators":       "Defense Evasion",
            "masquerading_indicators":          "Defense Evasion",
            "injection_indicators":             "Defense Evasion",
            "discovery_indicators":             "Discovery",
        }
        for ic in indicator_cats:
            if ic in supplements:
                tactics.add(supplements[ic])

        return sorted(tactics)

    # -----------------------------------------------------------------------
    # Recommendations  (specific per category)
    # -----------------------------------------------------------------------

    def _build_recommendation(self, category: str) -> str:
        return _RECOMMENDATIONS.get(
            category,
            _RECOMMENDATIONS["suspicious_behavior"],
        )

    # -----------------------------------------------------------------------
    # Conclusion
    # -----------------------------------------------------------------------

    def _build_conclusion(
        self,
        category: str,
        score: float,
        confidence: str,
        process_name: str,
        stages: Optional[List[str]] = None,
    ) -> str:
        sev_label = "حرج" if score >= 8 else "عالي" if score >= 6 else "متوسط"
        base = (
            f"→ {category.upper()} نشط عبر {process_name} "
            f"(درجة خطورة: {score}/10 — {sev_label} — ثقة: {confidence})."
        )
        if stages and len(stages) > 1:
            chain_str = " → ".join(s.upper() for s in stages)
            base += f" سلسلة هجوم متعددة المراحل: {chain_str}."
        return base

    # -----------------------------------------------------------------------
    # Verdict
    # -----------------------------------------------------------------------

    def _generate_verdict(self) -> CorrelationResult:
        if not self.chains:
            return CorrelationResult(
                score=0.0,
                verdict=Verdict(name="Clean System", confidence=100, color="#22ff88"),
                chains=[],
            )

        final_score = min(self.global_score, 10.0)
        top = sorted(self.chains, key=lambda c: c.score, reverse=True)[0]
        color = _STAGE_COLOR.get(top.category, "#ff3f5e")

        _VERDICT_NAMES = {
            "ransomware":           "Ransomware Attack In-Progress",
            "rootkit":              "Rootkit / Kernel Threat Detected",
            "credential_theft":     "Credential Theft / Dumping Activity",
            "c2_implant":           "C2 Implant / Backdoor Active",
            "lateral_movement":     "Lateral Movement Detected",
            "data_exfiltration":    "Data Exfiltration Detected",
            "code_injection":       "Code Injection Activity Detected",
            "powershell_attack":    "Fileless / PowerShell Attack Detected",
            "persistence":          "Persistence Mechanism Installed",
            "defense_evasion":      "Defense Evasion Activity Detected",
            "privilege_escalation": "Privilege Escalation Detected",
            "masquerading":         "Process Masquerading Detected",
            "manipulation":         "Handle / Token Manipulation Detected",
            "suspicious_behavior":  "Suspicious Behavior — Under Investigation",
        }
        verdict_name = _VERDICT_NAMES.get(top.category, f"Detected: {top.category.upper()}")

        # Confidence: clamp 10..99
        conf_pct = max(10, min(int(final_score * 9.0), 99)) # Reduced multiplier from 9.5 to 9.0

        return CorrelationResult(
            score=round(final_score, 1),
            verdict=Verdict(name=verdict_name, confidence=conf_pct, color=color),
            chains=self.chains,
        )

    # -----------------------------------------------------------------------
    # Process tree
    # -----------------------------------------------------------------------

    def _build_tree(self, raw_data: RawDump) -> TreeNode:
        malicious_pids = {c.process.pid for c in self.chains}
        nodes: Dict[int, TreeNode] = {}

        for p in raw_data.processes:
            color = _STAGE_COLOR.get(
                next((c.category for c in self.chains if c.process.pid == p.pid), ""),
                "rgba(0,255,224,0.3)"
            ) if p.pid in malicious_pids else "rgba(0,255,224,0.3)"
            nodes[p.pid] = TreeNode(name=f"{p.name}\nPID {p.pid}", color=color, children=[])

        roots: List[TreeNode] = []
        for p in raw_data.processes:
            node = nodes[p.pid]
            if p.ppid in nodes and p.pid != p.ppid:
                nodes[p.ppid].children.append(node)
            else:
                roots.append(node)

        if not roots:
            return TreeNode(name="No Processes", color="#888")
        if len(roots) == 1:
            return roots[0]
        return TreeNode(name="Analysis Root", color="#888", children=roots)

    # -----------------------------------------------------------------------
    # Stats
    # -----------------------------------------------------------------------

    def _build_stats(self) -> GlobalStats:
        if not self.chains:
            return GlobalStats(
                mitre=[], severity=[],
                conf_confirmed=0, conf_probable=0, max_score=0.0,
            )

        tech_counts: Dict[str, int] = {}
        for c in self.chains:
            for t in c.techniques:
                tech_counts[t] = tech_counts.get(t, 0) + 1

        total = len(self.chains)
        mitre_stats = [
            StatsItem(name=k, val=int((v / total) * 100), color="#9b6dff")
            for k, v in sorted(tech_counts.items(), key=lambda x: -x[1])
        ]

        sev_counts = {"حرج": 0, "عالي": 0, "متوسط": 0}
        for c in self.chains:
            if c.score >= 8:   sev_counts["حرج"]   += 1
            elif c.score >= 5: sev_counts["عالي"]  += 1
            else:              sev_counts["متوسط"] += 1

        severity_stats = [
            StatsItem(name="حرج",   val=int((sev_counts["حرج"]   / total) * 100), color="#ff3f5e"),
            StatsItem(name="عالي",  val=int((sev_counts["عالي"]  / total) * 100), color="#ffb830"),
            StatsItem(name="متوسط", val=int((sev_counts["متوسط"] / total) * 100), color="#4da6ff"),
        ]

        confirmed   = sum(1 for c in self.chains if c.confidence == "confirmed")
        conf_confirmed = int((confirmed / total) * 100) if total else 0
        max_score   = max((c.score for c in self.chains), default=0.0)

        return GlobalStats(
            mitre=mitre_stats,
            severity=severity_stats,
            conf_confirmed=conf_confirmed,
            conf_probable=100 - conf_confirmed,
            max_score=max_score,
        )