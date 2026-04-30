# -*- coding: utf-8 -*-
"""
dodo Security Forensics Suite - Professional Narrative Report Generator
Modern, print-optimized forensic memory analysis report with Arabic RTL support
"""

from datetime import datetime
import json


def _risk_color(level: str) -> tuple:
    return {
        "low":      ("#10b981", "#ecfdf5"),
        "medium":   ("#f59e0b", "#fffbeb"),
        "high":     ("#ef4444", "#fef2f2"),
        "critical": ("#dc2626", "#fef2f2"),
    }.get((level or "").lower(), ("#6b7280", "#f3f4f6"))


def _risk_label_ar(level: str) -> str:
    return {"low": "منخفض", "medium": "متوسط", "high": "عالٍ", "critical": "حرج"}.get((level or "").lower(), level or "-")


def _fmt_size(b) -> str:
    try:
        b = int(b)
        for u in ("B", "KB", "MB", "GB"):
            if b < 1024:
                return f"{b:.1f} {u}"
            b /= 1024
        return f"{b:.1f} TB"
    except:
        return "-"


class ForensicReportGenerator:
    """
    Professional forensic memory analysis report generator
    Produces modern, print-optimized HTML reports with Arabic support
    """
    
    def __init__(self, analysis_data: dict, metadata: dict):
        self.data = analysis_data or {}
        self.meta = metadata or {}

    def generate_html(self) -> str:
        try:
            return self._build_html()
        except Exception as e:
            import traceback
            traceback.print_exc()
            return self._error_html(str(e))

    def _error_html(self, error: str) -> str:
        return f"""<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head><meta charset="UTF-8"><title>خطأ في التقرير</title></head>
<body style="font-family:sans-serif;padding:40px;background:#f5f5f5">
<div style="max-width:600px;margin:0 auto;background:white;padding:30px;border-radius:16px">
<h1 style="color:#dc2626">⚠️ خطأ في توليد التقرير</h1>
<p style="color:#4b5563">{error}</p>
</div>
</body>
</html>"""

    def _build_html(self) -> str:
        meta = self.meta
        data = self.data

        level = (meta.get("risk_level") or "low").lower()
        score = int(meta.get("overall_risk_score") or 0)
        fill, bg = _risk_color(level)

        # Extract data
        processes = data.get("processes", [])
        network = data.get("network_connections", [])
        timeline = data.get("timeline_events", [])
        
        # Build indicators dictionary from multiple possible data structures
        indicators = self._extract_indicators(data)
        
        total_indicators = sum(len(v) for v in indicators.values())
        suspicious_procs = self._get_suspicious_processes(processes, indicators)
        suspicious_conns = self._get_suspicious_connections(network, indicators)
        
        # Metadata
        filename = meta.get("original_filename", "-")
        scan_date = meta.get("created_at", "-")
        duration = meta.get("duration_seconds", 0)
        file_size = _fmt_size(meta.get("file_size", 0))
        analysis_name = meta.get("analysis_name", "تحليل ذاكرة")
        target_system = meta.get("target_system", "Windows")
        generated_at = datetime.now().strftime("%Y-%m-%d %H:%M")
        analyst = meta.get("analyst", "dodo Security Team")
        
        # Count threat types (non-empty indicator categories)
        threat_type_count = len([k for k, v in indicators.items() if v])

        # Generate sections
        verdict = self._generate_verdict(level, indicators, suspicious_procs, threat_type_count)
        threats_html = self._generate_threats(indicators)
        timeline_html = self._generate_timeline(timeline, data)
        processes_html = self._generate_processes(suspicious_procs, indicators)
        network_html = self._generate_network(suspicious_conns, indicators)
        recs_html = self._generate_recommendations(level, indicators)

        # Build final HTML
        html = f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>تقرير التحليل الجنائي - {analysis_name}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@300;400;500;600;700;900&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root {{
  --brand: #0f172a;
  --brand2: #1e293b;
  --surface: #ffffff;
  --surface2: #f8fafc;
  --border: #e2e8f0;
  --text: #0f172a;
  --text2: #475569;
  --text3: #94a3b8;
  --risk-critical: #dc2626;
  --risk-high: #f59e0b;
  --risk-medium: #3b82f6;
  --risk-low: #10b981;
  --risk-bg-critical: #fef2f2;
  --risk-bg-high: #fffbeb;
}}

* {{ margin: 0; padding: 0; box-sizing: border-box; }}

body {{
  font-family: 'Cairo', sans-serif;
  background: var(--surface2);
  color: var(--text);
  font-size: 15px;
  line-height: 1.75;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}}

/* Layout */
.page {{ max-width: 1000px; margin: 0 auto; padding: 40px 24px 80px; }}

/* Cover Card */
.cover {{
  background: var(--brand);
  color: #fff;
  border-radius: 24px;
  margin-bottom: 32px;
  overflow: hidden;
}}
.cover-top {{
  background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 60%, #1e293b 100%);
  padding: 40px 48px 32px;
}}
.cover-brand {{
  font-size: 12px;
  letter-spacing: 3px;
  text-transform: uppercase;
  opacity: 0.6;
  margin-bottom: 16px;
  font-weight: 600;
}}
.cover-title {{ font-size: 28px; font-weight: 900; margin-bottom: 8px; line-height: 1.3; }}
.cover-subtitle {{ font-size: 14px; opacity: 0.65; margin-bottom: 28px; }}
.cover-meta {{
  display: flex;
  gap: 24px;
  flex-wrap: wrap;
  font-size: 13px;
  opacity: 0.75;
  border-top: 1px solid rgba(255,255,255,0.1);
  padding-top: 20px;
}}
.cover-meta-item {{ display: flex; align-items: center; gap: 8px; }}
.cover-meta-item strong {{ opacity: 1; color: #93c5fd; }}

/* Risk Bar */
.cover-risk-bar {{
  background: var(--risk-critical);
  padding: 20px 48px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 16px;
}}
.cover-risk-label {{ font-size: 14px; font-weight: 700; color: white; opacity: 0.9; }}
.risk-level-dots {{ display: flex; gap: 6px; }}
.risk-dot {{ width: 14px; height: 14px; border-radius: 50%; background: rgba(255,255,255,0.3); }}
.risk-dot.active {{ background: white; }}
.risk-score-big {{ font-size: 36px; font-weight: 900; color: white; line-height: 1; }}
.risk-score-label {{ font-size: 11px; color: rgba(255,255,255,0.7); text-align: center; }}

/* Verdict Card */
.verdict-card {{
  background: var(--surface);
  border-radius: 20px;
  padding: 32px 40px;
  margin-bottom: 28px;
  border-right: 6px solid var(--risk-critical);
  box-shadow: 0 2px 8px rgba(0,0,0,0.05);
}}
.verdict-label {{
  font-size: 11px;
  letter-spacing: 3px;
  text-transform: uppercase;
  color: var(--risk-critical);
  font-weight: 700;
  margin-bottom: 12px;
}}
.verdict-title {{ font-size: 22px; font-weight: 800; margin-bottom: 16px; line-height: 1.4; }}
.verdict-body {{ font-size: 15px; color: var(--text2); line-height: 1.9; }}
.verdict-body strong {{ color: var(--text); }}

/* Sections */
.section {{ margin-bottom: 40px; }}
.section-header {{
  display: flex;
  align-items: center;
  gap: 14px;
  margin-bottom: 20px;
  padding-bottom: 14px;
  border-bottom: 2px solid var(--border);
}}
.section-icon {{
  width: 44px;
  height: 44px;
  border-radius: 12px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 20px;
  flex-shrink: 0;
}}
.section-title {{ font-size: 20px; font-weight: 800; }}
.section-subtitle {{ font-size: 13px; color: var(--text3); margin-top: 2px; }}
.section-badge {{
  margin-right: auto;
  background: var(--surface2);
  border: 1px solid var(--border);
  border-radius: 20px;
  padding: 3px 14px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text2);
}}

/* Stats Row */
.stats-row {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 16px;
  margin-bottom: 28px;
}}
.stat-card {{
  background: var(--surface);
  border-radius: 16px;
  padding: 20px 24px;
  border: 1px solid var(--border);
  text-align: center;
}}
.stat-card.danger {{ border-color: #fca5a5; background: #fff5f5; }}
.stat-card.warn {{ border-color: #fcd34d; background: #fffbeb; }}
.stat-n {{ font-size: 32px; font-weight: 900; line-height: 1; }}
.stat-l {{ font-size: 12px; color: var(--text3); margin-top: 4px; font-weight: 500; }}

/* Threat Grid */
.threat-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(420px, 1fr));
  gap: 20px;
}}
.threat-card {{
  background: var(--surface);
  border-radius: 16px;
  overflow: hidden;
  border: 1px solid var(--border);
  transition: box-shadow 0.2s;
}}
.threat-card:hover {{ box-shadow: 0 8px 32px rgba(0,0,0,0.08); }}
.threat-card-header {{
  padding: 18px 22px;
  display: flex;
  align-items: center;
  gap: 14px;
  border-bottom: 1px solid var(--border);
}}
.threat-card-icon {{
  width: 42px;
  height: 42px;
  border-radius: 10px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 20px;
  flex-shrink: 0;
}}
.threat-card-title {{ font-size: 15px; font-weight: 700; }}
.threat-card-count {{
  margin-right: auto;
  font-size: 12px;
  font-weight: 700;
  color: white;
  padding: 3px 12px;
  border-radius: 20px;
}}
.threat-card-body {{ padding: 18px 22px; }}
.threat-what-label {{ font-size: 11px; letter-spacing: 2px; text-transform: uppercase; color: var(--text3); font-weight: 600; margin-bottom: 4px; }}
.threat-what {{ font-size: 14px; color: var(--text); margin-bottom: 10px; font-weight: 500; }}
.threat-impact {{
  background: var(--surface2);
  border-radius: 8px;
  padding: 10px 14px;
  font-size: 13px;
  color: var(--text2);
  margin-top: 10px;
  border-right: 3px solid;
}}
.threat-evidence {{
  margin-top: 14px;
  border-top: 1px solid var(--border);
  padding-top: 14px;
}}
.threat-evidence-title {{
  font-size: 11px;
  letter-spacing: 2px;
  text-transform: uppercase;
  color: var(--text3);
  font-weight: 600;
  margin-bottom: 8px;
}}
.evidence-item {{
  display: flex;
  gap: 8px;
  align-items: flex-start;
  font-size: 12px;
  color: var(--text2);
  padding: 6px 0;
  border-bottom: 1px solid var(--border);
  font-family: 'JetBrains Mono', monospace;
}}
.evidence-item:last-child {{ border-bottom: none; }}
.evidence-dot {{
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--text3);
  flex-shrink: 0;
  margin-top: 5px;
}}

/* Timeline - Enhanced */
.timeline {{ position: relative; padding-right: 28px; }}
.timeline::before {{
  content: '';
  position: absolute;
  right: 8px;
  top: 0;
  bottom: 0;
  width: 2px;
  background: var(--border);
}}
.timeline-item {{
  display: flex;
  gap: 20px;
  margin-bottom: 24px;
  position: relative;
}}
.timeline-dot {{
  width: 18px;
  height: 18px;
  border-radius: 50%;
  flex-shrink: 0;
  position: absolute;
  right: -9px;
  top: 4px;
  border: 3px solid var(--surface);
  box-shadow: 0 0 0 2px;
}}
.timeline-item-content {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 16px 20px;
  flex: 1;
  margin-right: 28px;
}}
.timeline-item-header {{
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}}
.timeline-time {{
  font-family: 'JetBrains Mono', monospace;
  font-size: 13px;
  font-weight: 600;
  color: var(--text);
  background: var(--surface2);
  padding: 2px 8px;
  border-radius: 6px;
}}
.timeline-type {{
  font-weight: 800;
  font-size: 14px;
  padding: 2px 10px;
  border-radius: 20px;
  background: var(--surface2);
}}
.timeline-component {{
  font-size: 13px;
  font-weight: 600;
  color: var(--brand);
  background: #eef2ff;
  padding: 2px 10px;
  border-radius: 20px;
  margin-right: auto;
  font-family: 'JetBrains Mono', monospace;
}}
.timeline-event {{
  font-size: 13px;
  color: var(--text2);
  margin-top: 8px;
  line-height: 1.6;
}}

/* Tables */
.evidence-table-wrap {{ overflow-x: auto; border-radius: 12px; border: 1px solid var(--border); }}
.evidence-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
.evidence-table th {{
  padding: 12px 18px;
  text-align: right;
  background: var(--surface2);
  color: var(--text3);
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 1px;
  text-transform: uppercase;
  border-bottom: 1px solid var(--border);
}}
.evidence-table td {{
  padding: 14px 18px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}}
.evidence-table tr:last-child td {{ border-bottom: none; }}
.evidence-table tr:hover td {{ background: var(--surface2); }}
.proc-name {{ font-weight: 700; font-size: 14px; }}
.proc-pid {{ font-family: 'JetBrains Mono', monospace; font-size: 12px; color: var(--text3); }}
.proc-path {{ font-family: 'JetBrains Mono', monospace; font-size: 11px; color: var(--text2); word-break: break-all; }}
.risk-pill {{
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 12px;
  border-radius: 20px;
  font-size: 11px;
  font-weight: 700;
}}
.risk-pill.critical {{ background: #fef2f2; color: #dc2626; }}
.risk-pill.high {{ background: #fffbeb; color: #f59e0b; }}
.risk-pill.medium {{ background: #eff6ff; color: #3b82f6; }}
.risk-pill.low {{ background: #ecfdf5; color: #10b981; }}

/* Recommendations */
.rec-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(380px, 1fr));
  gap: 16px;
}}
.rec-card {{
  background: var(--surface);
  border-radius: 14px;
  padding: 20px 24px;
  border: 1px solid var(--border);
  display: flex;
  gap: 14px;
}}
.rec-card.urgent {{
  border-color: #fca5a5;
  background: linear-gradient(135deg, #fff5f5, #fff);
}}
.rec-card.important {{
  border-color: #fcd34d;
  background: linear-gradient(135deg, #fffbeb, #fff);
}}
.rec-num {{
  width: 36px;
  height: 36px;
  border-radius: 50%;
  background: var(--brand);
  color: white;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 15px;
  font-weight: 700;
  flex-shrink: 0;
}}
.rec-card.urgent .rec-num {{ background: #ef4444; }}
.rec-card.important .rec-num {{ background: #f59e0b; }}
.rec-title {{ font-weight: 700; font-size: 14px; margin-bottom: 4px; }}
.rec-body {{ font-size: 13px; color: var(--text2); }}
.rec-urgent-badge {{
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 2px;
  text-transform: uppercase;
  color: #ef4444;
  margin-top: 6px;
}}

/* Disclaimer */
.disclaimer {{
  background: #fffbeb;
  border: 1px solid #fcd34d;
  border-radius: 12px;
  padding: 16px 22px;
  font-size: 13px;
  color: #92400e;
  margin-bottom: 28px;
  display: flex;
  gap: 10px;
  align-items: flex-start;
}}

/* Footer */
.report-footer {{
  text-align: center;
  padding: 32px 0 0;
  border-top: 1px solid var(--border);
  color: var(--text3);
  font-size: 13px;
}}
.print-btn {{
  background: var(--brand);
  color: white;
  border: none;
  padding: 14px 36px;
  border-radius: 10px;
  font-size: 14px;
  font-weight: 700;
  cursor: pointer;
  margin-bottom: 20px;
  font-family: 'Cairo', sans-serif;
  transition: background 0.2s;
}}
.print-btn:hover {{ background: #1e3a5f; }}

/* Story / Narrative */
.story-paragraph {{ font-size: 15px; color: var(--text2); margin-bottom: 16px; }}
.story-highlight {{
  display: inline-block;
  background: var(--risk-bg-critical);
  color: var(--risk-critical);
  padding: 1px 8px;
  border-radius: 4px;
  font-weight: 700;
}}

/* Responsive */
@media (max-width: 640px) {{
  .page {{ padding: 16px; }}
  .cover-top {{ padding: 24px; }}
  .cover-risk-bar {{ padding: 16px 24px; flex-direction: column; align-items: flex-start; }}
  .threat-grid, .rec-grid {{ grid-template-columns: 1fr; }}
  .stats-row {{ grid-template-columns: repeat(2, 1fr); }}
  .timeline-item-header {{ flex-direction: column; align-items: flex-start; gap: 8px; }}
  .timeline-component {{ margin-right: 0; }}
}}

@media print {{
  body {{ background: white; }}
  .cover {{ border-radius: 0; }}
  .print-btn {{ display: none; }}
  .page {{ padding: 0; }}
  .threat-card:hover {{ box-shadow: none; }}
}}
</style>
</head>
<body>
<div class="page">

<!-- Cover -->
<div class="cover">
  <div class="cover-top">
    <div class="cover-brand">dodo Security · Forensics Suite · تقرير سري ومحمي</div>
    <div class="cover-title">{analysis_name}</div>
    <div class="cover-subtitle">تقرير التحليل الجنائي للذاكرة — نسخة مفصّلة مع شرح سردي</div>
    <div class="cover-meta">
      <div class="cover-meta-item">📁 <span>الملف: <strong>{filename}</strong></span></div>
      <div class="cover-meta-item">📅 <span>تاريخ الفحص: <strong>{scan_date}</strong></span></div>
      <div class="cover-meta-item">💻 <span>النظام: <strong>{target_system}</strong></span></div>
      <div class="cover-meta-item">⏱️ <span>مدة التحليل: <strong>{duration} ث</strong></span></div>
      <div class="cover-meta-item">💾 <span>حجم الذاكرة: <strong>{file_size}</strong></span></div>
      <div class="cover-meta-item">👤 <span>المحلل: <strong>{analyst}</strong></span></div>
    </div>
  </div>
  <div class="cover-risk-bar">
    <div>
      <div class="cover-risk-label">مستوى الخطورة الإجمالي</div>
      <div style="font-size:12px;color:rgba(255,255,255,0.65);margin-top:4px">بناءً على {total_indicators} مؤشر تهديد</div>
    </div>
    <div class="cover-risk-right" style="display:flex;align-items:center;gap:20px">
      <div class="risk-level-dots">
        {self._risk_dots(level)}
      </div>
      <div>
        <div class="risk-score-big">{score}</div>
        <div class="risk-score-label">{_risk_label_ar(level)}</div>
      </div>
    </div>
  </div>
</div>

<!-- Disclaimer -->
<div class="disclaimer">
  <span>⚠️</span>
  <div>هذا التقرير  سري ومحمي  . المعلومات الواردة فيه مخصصة لفريق الأمن السيبراني المختص فقط. التقرير مبني على بيانات تحليل آلي ويُنصح بمراجعة خبير أمني قبل اتخاذ أي قرار.</div>
</div>

<!-- Stats Row -->
<div class="stats-row">
  <div class="stat-card">
    <div class="stat-n">{len(processes)}</div>
    <div class="stat-l">إجمالي العمليات</div>
  </div>
  <div class="stat-card {'danger' if suspicious_procs else ''}">
    <div class="stat-n" style="color:{'#ef4444' if suspicious_procs else 'inherit'}">{len(suspicious_procs)}</div>
    <div class="stat-l">عمليات مشبوهة</div>
  </div>
  <div class="stat-card">
    <div class="stat-n">{len(network)}</div>
    <div class="stat-l">اتصالات شبكية</div>
  </div>
  <div class="stat-card {'danger' if suspicious_conns else ''}">
    <div class="stat-n" style="color:{'#ef4444' if suspicious_conns else 'inherit'}">{len(suspicious_conns)}</div>
    <div class="stat-l">اتصالات مشبوهة</div>
  </div>
  <div class="stat-card {'danger' if total_indicators > 0 else ''}">
    <div class="stat-n" style="color:{'#ef4444' if total_indicators > 0 else 'inherit'}">{total_indicators}</div>
    <div class="stat-l">مؤشرات التهديد</div>
  </div>
  <div class="stat-card">
    <div class="stat-n">{threat_type_count}</div>
    <div class="stat-l">أنواع التهديدات</div>
  </div>
</div>

{verdict}

<!-- Threats Section -->
<div class="section">
  <div class="section-header">
    <div class="section-icon" style="background:#fef2f2">⚠️</div>
    <div>
      <div class="section-title">التهديدات المكتشفة</div>
      <div class="section-subtitle">شرح مفصل لكل تهديد، ماذا يفعل وما خطورته</div>
    </div>
    <div class="section-badge">{threat_type_count} تهديد</div>
  </div>
  {threats_html}
</div>

<!-- Timeline -->
<div class="section">
  <div class="section-header">
    <div class="section-icon" style="background:#eff6ff">📅</div>
    <div>
      <div class="section-title">الجدول الزمني للأحداث</div>
      <div class="section-subtitle">ماذا حدث؟ ومتى؟ — مرتبة زمنياً</div>
    </div>
  </div>
  {timeline_html}
</div>

<!-- Process Evidence -->
<div class="section">
  <div class="section-header">
    <div class="section-icon" style="background:#f0fdf4">🖥️</div>
    <div>
      <div class="section-title">الأدلة: العمليات المشبوهة</div>
      <div class="section-subtitle">البرامج التي كانت تعمل وتصرفت بشكل مريب</div>
    </div>
    <div class="section-badge">{len(suspicious_procs)} عملية</div>
  </div>
  {processes_html}
</div>

<!-- Network Evidence -->
<div class="section">
  <div class="section-header">
    <div class="section-icon" style="background:#fff7ed">🌐</div>
    <div>
      <div class="section-title">الأدلة: الاتصالات الشبكية المشبوهة</div>
      <div class="section-subtitle">اتصالات خارجية تستحق التحقيق</div>
    </div>
    <div class="section-badge">{len(suspicious_conns)} اتصال</div>
  </div>
  {network_html}
</div>

<!-- Recommendations -->
<div class="section">
  <div class="section-header">
    <div class="section-icon" style="background:#eff6ff">💡</div>
    <div>
      <div class="section-title">الإجراءات الموصى بها</div>
      <div class="section-subtitle">ماذا يجب أن نفعل الآن؟</div>
    </div>
  </div>
  {recs_html}
</div>

<!-- Footer -->
<div class="report-footer">
  <button class="print-btn" onclick="window.print()">🖨️ طباعة التقرير</button>
  <p>تم توليد هذا التقرير آلياً بواسطة <strong>dodo Security Forensics Suite</strong></p>
  <p style="margin-top:6px">{generated_at} · نُنصح دائماً بمراجعة خبير أمني متخصص</p>
</div>

</div>
</body>
</html>"""
        return html

    def _risk_dots(self, level: str) -> str:
        """Generate risk level dots for cover"""
        levels = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        active = levels.get(level.lower(), 1)
        dots = []
        for i in range(1, 5):
            active_class = "active" if i <= active else ""
            dots.append(f'<div class="risk-dot {active_class}"></div>')
        return "".join(dots)

    def _extract_indicators(self, data: dict) -> dict:
        """Extract all indicators from data with multiple possible key names"""
        return {
            "c2": data.get("c2_indicators", data.get("c2", data.get("C2", []))),
            "persistence": data.get("persistence_indicators", data.get("persistence", [])),
            "powershell": data.get("powershell_threats", data.get("powershell", [])),
            "lateral": data.get("lateral_movement_indicators", data.get("lateral_movement", data.get("lateral", []))),
            "exfil": data.get("exfiltration_indicators", data.get("exfiltration", data.get("exfil", []))),
            "credential": data.get("credential_theft_indicators", data.get("credential_theft", data.get("credential", []))),
            "ransomware": data.get("ransomware_indicators", data.get("ransomware", [])),
            "injection": data.get("injection_indicators", data.get("injection", [])),
            "rootkit": data.get("rootkit_indicators", data.get("rootkit", [])),
            "defense_evasion": data.get("defense_evasion_indicators", data.get("defense_evasion", [])),
        }

    def _get_suspicious_processes(self, processes: list, indicators: dict) -> list:
        """Extract suspicious processes from multiple sources"""
        suspicious = []
        
        # From processes list
        for p in processes:
            if p.get("is_suspicious") or str(p.get("risk", "")).lower() in ("high", "critical"):
                suspicious.append(p)
        
        # From indicators
        for ind_type, items in indicators.items():
            for item in items:
                if isinstance(item, dict):
                    proc_name = item.get("process_name", item.get("process", item.get("name", "")))
                    if proc_name:
                        suspicious.append({
                            "name": proc_name,
                            "pid": item.get("pid", "-"),
                            "ppid": item.get("ppid", "-"),
                            "path": item.get("path", item.get("command_line", "-")),
                            "risk": item.get("risk", item.get("severity", "high"))
                        })
        
        # Deduplicate
        seen = set()
        unique = []
        for p in suspicious:
            key = f"{p.get('name', '')}_{p.get('pid', '')}"
            if key not in seen:
                seen.add(key)
                unique.append(p)
        
        return unique[:15]

    def _get_suspicious_connections(self, network: list, indicators: dict) -> list:
        """Extract suspicious connections from multiple sources"""
        suspicious = []
        
        # From network list
        for c in network:
            if c.get("is_suspicious") or str(c.get("risk", "")).lower() in ("high", "critical"):
                suspicious.append(c)
        
        # From C2 indicators
        c2_items = indicators.get("c2", [])
        for item in c2_items:
            if isinstance(item, dict):
                details = item.get("details", {})
                suspicious.append({
                    "process_name": item.get("process_name", item.get("process", "-")),
                    "local_address": item.get("local_address", details.get("local_address", "-")),
                    "local_port": item.get("local_port", details.get("local_port", "-")),
                    "remote_address": item.get("remote_address", details.get("remote_address", "-")),
                    "remote_port": item.get("remote_port", details.get("remote_port", "-")),
                    "protocol": item.get("protocol", details.get("protocol", "TCP")),
                    "risk": item.get("risk", item.get("severity", "critical"))
                })
        
        return suspicious[:10]

    def _generate_verdict(self, level: str, indicators: dict, suspicious_procs: list, threat_count: int) -> str:
        """Generate narrative verdict"""
        threat_names = []
        threat_map = {
            "c2": "اتصال بخوادم التحكم (C2)",
            "credential": "سرقة بيانات الاعتماد",
            "exfil": "تسرب بيانات",
            "persistence": "آلية البقاء الدائم",
            "powershell": "استغلال PowerShell",
            "lateral": "حركة横向 (انتشار)",
            "injection": "حقن كود",
            "ransomware": "برامج الفدية",
            "rootkit": "Rootkit",
            "defense_evasion": "تجاوز الدفاعات"
        }
        
        for key, name in threat_map.items():
            if indicators.get(key):
                threat_names.append(name)
        
        threat_text = ", ".join(threat_names[:4])
        if len(threat_names) > 4:
            threat_text += f" و{len(threat_names)-4} أنواع أخرى"
        
        proc_names = ", ".join([p.get("name", "?") for p in suspicious_procs[:3]])
        
        if level in ["critical", "high"]:
            verdict = f"""
            <div class="verdict-card">
              <div class="verdict-label">الحكم الأمني</div>
              <div class="verdict-title" style="color:#dc2626">خطر حرج: الجهاز مخترق ويتطلب تدخلاً فورياً</div>
              <div class="verdict-body">
                <p class="story-paragraph">خلال تحليل عينة الذاكرة المستخرجة، رصد النظام <span class="story-highlight">{threat_count} نوع من التهديدات</span> وعدد <span class="story-highlight">{sum(len(v) for v in indicators.values())} مؤشر</span> على نشاط خبيث. تبيّن أن البرامج التالية كانت تعمل بشكل مريب: <strong>{proc_names or "عمليات مشبوهة"}</strong>.</p>
                {self._c2_statement(indicators)}
                {self._credential_statement(indicators)}
                {self._persistence_statement(indicators)}
              </div>
            </div>
            """
        else:
            verdict = f"""
            <div class="verdict-card" style="border-right-color:#10b981">
              <div class="verdict-label" style="color:#10b981">الحكم الأمني</div>
              <div class="verdict-title" style="color:#10b981">منخفض المخاطر: لم يتم اكتشاف نشاط خبيث مؤكد</div>
              <div class="verdict-body">
                <p class="story-paragraph">لم يتم العثور على مؤشرات واضحة لاختراق أو نشاط خبيث في عينة الذاكرة. النظام يبدو في حالة طبيعية، ولكن يُنصح بمراجعة النتائج للتأكد من عدم وجود أنشطة خفية.</p>
              </div>
            </div>
            """
        
        return verdict

    def _c2_statement(self, indicators: dict) -> str:
        if indicators.get("c2"):
            return '<p class="story-paragraph">كذلك وُجد أن الجهاز <span class="story-highlight">يتواصل مع خوادم خارجية مشبوهة</span> — وهو ما يُعرف بـ"اتصال C2"، ويعني أن شخصاً ما يُصدر أوامر لهذا الجهاز عن بُعد.</p>'
        return ""

    def _credential_statement(self, indicators: dict) -> str:
        if indicators.get("credential"):
            return '<p class="story-paragraph">تم اكتشاف <span class="story-highlight">محاولات لسرقة بيانات اعتماد المستخدمين</span> من ذاكرة النظام، مما يشير إلى أن المهاجم يحاول الوصول إلى حسابات أخرى.</p>'
        return ""

    def _persistence_statement(self, indicators: dict) -> str:
        if indicators.get("persistence"):
            return '<p class="story-paragraph">زرع المهاجم أيضاً <span class="story-highlight">آلية للبقاء الدائم في النظام</span>، بمعنى أن إعادة تشغيل الجهاز لن تُزيل العدوى دون التدخل الصريح لإزالة هذه الآليات.</p>'
        return ""

    def _generate_threats(self, indicators: dict) -> str:
        """Generate threat cards with detailed descriptions"""
        threat_configs = {
            "c2": {
                "icon": "📡",
                "color": "#7c3aed",
                "title": "اتصال بخادم التحكم (C2)",
                "what": "الجهاز يتواصل مع خادم خارجي يديره المهاجم لتلقي الأوامر.",
                "impact": "المهاجم قادر على التحكم الكامل في الجهاز عن بُعد."
            },
            "credential": {
                "icon": "🔑",
                "color": "#ec4899",
                "title": "سرقة بيانات الاعتماد",
                "what": "محاولة استخراج كلمات المرور والمفاتيح من ذاكرة النظام.",
                "impact": "المهاجم يستطيع الوصول إلى حسابات المستخدمين والأنظمة الأخرى."
            },
            "persistence": {
                "icon": "🔁",
                "color": "#f59e0b",
                "title": "آلية البقاء الدائم",
                "what": "المهاجم زرع آلية تبقيه في النظام حتى بعد إعادة التشغيل.",
                "impact": "لن تختفي العدوى بمجرد إيقاف الجهاز أو إعادة تشغيله."
            },
            "powershell": {
                "icon": "⌨️",
                "color": "#0891b2",
                "title": "استغلال PowerShell",
                "what": "استخدام أداة PowerShell لتنفيذ أوامر خبيثة.",
                "impact": "تجاوز بعض برامج الحماية باستخدام أدوات النظام الأصلية."
            },
            "lateral": {
                "icon": "🚪",
                "color": "#3b82f6",
                "title": "حركة横向 (انتشار)",
                "what": "محاولة الوصول إلى أجهزة أخرى في الشبكة الداخلية.",
                "impact": "المهاجم يحاول التوسع داخل الشبكة والوصول إلى أنظمة إضافية."
            },
            "exfil": {
                "icon": "📤",
                "color": "#dc2626",
                "title": "تسرب البيانات",
                "what": "محاولة إرسال بيانات حساسة خارج الشبكة.",
                "impact": "تسرب معلومات سرية أو بيانات عملاء خارج المؤسسة."
            },
            "injection": {
                "icon": "💉",
                "color": "#8b5cf6",
                "title": "حقن الكود",
                "what": "حقن كود خبيث في عمليات شرعية.",
                "impact": "إخفاء النشاط الخبيث داخل عمليات موثوقة."
            },
            "ransomware": {
                "icon": "🔒",
                "color": "#dc2626",
                "title": "برامج الفدية",
                "what": "محاولة تشغيل برنامج فدية لتشفير الملفات.",
                "impact": "فقدان الوصول إلى البيانات الحيوية وطلب فدية."
            },
            "rootkit": {
                "icon": "👑",
                "color": "#991b1b",
                "title": "Rootkit",
                "what": "برنامج يخفي وجوده ونشاطه عن نظام التشغيل.",
                "impact": "صعوبة شديدة في اكتشاف وإزالة العدوى."
            },
            "defense_evasion": {
                "icon": "🛡️",
                "color": "#6b7280",
                "title": "تجاوز الدفاعات",
                "what": "محاولة تعطيل أو تجاوز برامج الحماية.",
                "impact": "صعوبة اكتشاف النشاط الخبيث من قبل أدوات الأمان."
            }
        }
        
        html = '<div class="threat-grid">'
        
        for threat_key, items in indicators.items():
            if not items:
                continue
            
            config = threat_configs.get(threat_key, {
                "icon": "⚠️",
                "color": "#6b7280",
                "title": threat_key.replace("_", " ").title(),
                "what": "نشاط خبيث تم اكتشافه في النظام.",
                "impact": "يجب التحقيق في هذا النشاط."
            })
            
            html += f"""
            <div class="threat-card">
              <div class="threat-card-header">
                <div class="threat-card-icon" style="background:{config['color']}18">{config['icon']}</div>
                <div>
                  <div class="threat-card-title">{config['title']}</div>
                </div>
                <div class="threat-card-count" style="background:{config['color']}">{len(items)}</div>
              </div>
              <div class="threat-card-body">
                <div class="threat-what-label">ما هذا التهديد؟</div>
                <div class="threat-what">{config['what']}</div>
                <div class="threat-impact" style="border-right-color:{config['color']};background:{config['color']}08">
                  <strong>التأثير المحتمل:</strong> {config['impact']}
                </div>
                <div class="threat-evidence">
                  <div class="threat-evidence-title">الأدلة التقنية</div>
            """
            
            for item in items[:3]:
                if isinstance(item, dict):
                    desc = item.get("description", item.get("details", item.get("summary", "")))
                    pid = item.get("pid", "-")
                    proc = item.get("process_name", item.get("process", "-"))
                    
                    if desc and desc != "-":
                        evidence_text = f"{desc[:100]}"
                        if pid != "-":
                            evidence_text += f" <span style='color:#94a3b8'>(PID:{pid} | {proc})</span>"
                        html += f"""
                <div class="evidence-item">
                  <div class="evidence-dot" style="background:{config['color']}"></div>
                  <div>{evidence_text}</div>
                </div>
                        """
                    elif proc != "-":
                        html += f"""
                <div class="evidence-item">
                  <div class="evidence-dot" style="background:{config['color']}"></div>
                  <div>عملية مشبوهة: {proc} <span style='color:#94a3b8'>(PID:{pid})</span></div>
                </div>
                        """
            
            html += """
                </div>
              </div>
            </div>
            """
        
        if not any(indicators.values()):
            html += '<div style="text-align:center;padding:40px;color:var(--text3)">لم يتم اكتشاف مؤشرات تهديد</div>'
        
        html += '</div>'
        return html

    def _generate_timeline(self, timeline: list, data: dict) -> str:
        """
        Generate timeline with MALICIOUS EVENTS from correlation/indicators only.
        Skip normal Windows system processes (System, smss.exe, csrss.exe, etc.)
        """
        all_events = []
        
        normal_system_processes = {
            "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
            "lsass.exe", "svchost.exe", "spoolsv.exe", "explorer.exe", "chrome.exe",
            "teams.exe", "excel.exe", "winlogon.exe", "dwm.exe", "taskmgr.exe"
        }
        
        attack_chains = data.get("attack_chains", [])
        for chain in attack_chains:
            process_info = chain.get("process", {})
            process_name = chain.get("process_name", process_info.get("name", "-"))
            pid = chain.get("pid", process_info.get("pid", "-"))
            score = chain.get("score", 0)
            
            indicators_list = chain.get("indicators", [])
            for ind in indicators_list:
                ind_type = ind.get("type", "مؤشر")
                ind_desc = ind.get("desc", "")
                ind_sev = ind.get("sev", "high")
                
                if ind_desc and len(ind_desc) > 10:
                    all_events.append({
                        "time": chain.get("timestamp", chain.get("created_at", "الآن")),
                        "type": ind_type,
                        "component": f"{process_name} (PID:{pid})" if pid and pid != "-" else process_name,
                        "description": ind_desc,
                        "risk": ind_sev,
                        "technique": chain.get("techniques", [""])[0] if chain.get("techniques") else ""
                    })
            
            story = chain.get("story", [])
            for step in story:
                ts = step.get("timestamp", step.get("time", "-"))
                if ts and ts != "-":
                    event_type = step.get("label", step.get("type", "حدث"))
                    description = step.get("text", step.get("description", ""))
                    
                    if description and len(description) > 5:
                        all_events.append({
                            "time": ts,
                            "type": event_type,
                            "component": f"{process_name} (PID:{pid})" if pid and pid != "-" else process_name,
                            "description": description,
                            "risk": "critical" if score > 7 else ("high" if score > 5 else "medium")
                        })
        
        indicator_mappings = [
            ("handle_indicators", "تلاعب بمقابض النظام", "🔧"),
            ("credential_indicators", "سرقة بيانات اعتماد", "🔑"),
            ("credential_theft_indicators", "سرقة بيانات اعتماد", "🔑"),
            ("c2_indicators", "اتصال C2", "🌐"),
            ("injection_indicators", "حقن كود", "💉"),
            ("exfiltration_indicators", "تسرب بيانات", "📤"),
            ("persistence_indicators", "آلية بقاء", "🔄"),
            ("powershell_threats", "تهديد PowerShell", "⌨️"),
            ("defense_evasion_indicators", "تجاوز دفاع", "🛡️"),
            ("lateral_movement_indicators", "حركة横向", "🚪"),
            ("privilege_escalation_indicators", "رفع صلاحيات", "🔼"),
            ("ransomware_indicators", "برنامج فدية", "🔒"),
            ("masquerading_indicators", "انتحال هوية", "🎭"),
            ("rootkit_indicators", "Rootkit", "👑"),
            ("process_anomalies", "سلوك غير طبيعي", "⚠️"),
        ]
        
        for key, default_type, icon in indicator_mappings:
            items = data.get(key, [])
            for item in items:
                proc = item.get("process_name", item.get("process", item.get("name", "-")))
                
                if proc and proc.lower() in normal_system_processes:
                    continue
                
                if not proc or proc == "-":
                    continue
                
                desc = item.get("description", item.get("details", item.get("summary", "")))
                
                if not desc or len(str(desc)) < 10:
                    continue
                
                ts = item.get("timestamp", item.get("time", item.get("created_at", "الآن")))
                risk = item.get("risk", item.get("severity", "high"))
                
                technique = item.get("technique", item.get("mitre_id", ""))
                
                all_events.append({
                    "time": ts if ts and ts != "-" else "الآن",
                    "type": default_type,
                    "component": f"{proc} (PID:{item.get('pid', '-')})",
                    "description": str(desc)[:200],
                    "risk": str(risk).lower(),
                    "technique": str(technique) if technique else ""
                })
        
        # Skip normal timeline events - they show Windows boot processes only
        # Uncomment below ONLY if you have malicious process events in timeline
        # for e in timeline:
        #     ts = e.get("timestamp", e.get("time", "-"))
        #     if ts and ts != "-":
        #         process = e.get("process_name", e.get("process", "-"))
        #         if process and process.lower() in normal_system_processes:
        #             continue
        #         event_type = e.get("event_type", e.get("event", "حدث"))
        #         description = e.get("description", e.get("details", ""))
        #         if description and len(description) > 10:
        #             all_events.append({
        #                 "time": ts,
        #                 "type": event_type,
        #                 "component": f"{process} (PID:{e.get('pid', '-')})",
        #                 "description": description[:200],
        #                 "risk": e.get("risk", "medium")
        #             })
        
        if not all_events:
            return '<p style="text-align:center;padding:40px;color:var(--text3)">لم يتم اكتشاف أحداث مشبوهة في الجدول الزمني</p>'
        
        risk_colors = {
            "critical": ("#dc2626", "#fef2f2"),
            "high": ("#f59e0b", "#fffbeb"),
            "medium": ("#3b82f6", "#eff6ff"),
            "low": ("#10b981", "#ecfdf5"),
        }
        
        html = '<div class="timeline">'
        
        for e in all_events:
            risk = e.get("risk", "medium").lower()
            fill, bg = risk_colors.get(risk, ("#6b7280", "#f3f4f6"))
            
            risk_label = {"critical": "حرج", "high": "عالي", "medium": "متوسط", "low": "منخفض"}.get(risk, risk)
            
            component = e.get("component", "-")
            description = e.get("description", "")[:180] if e.get("description") else "لا توجد تفاصيل"
            technique = e.get("technique", "")
            
            html += f"""
            <div class="timeline-item">
              <div class="timeline-dot" style="background:{fill};box-shadow-color:{fill}"></div>
              <div class="timeline-item-content" style="border-right:4px solid {fill}">
                <div class="timeline-item-header">
                  <span class="timeline-time">{e['time']}</span>
                  <span class="risk-pill" style="background:{bg};color:{fill}">{risk_label}</span>
                  <span class="timeline-component">{component}</span>
                </div>
                <div class="timeline-event">{description}</div>
                {f'<div style="font-size:11px;color:#94a3b8;margin-top:4px;font-family:JetBrains Mono">{technique}</div>' if technique else ''}
              </div>
            </div>
            """
        
        html += '</div>'
        return html

    def _generate_processes(self, procs: list, indicators: dict = None) -> str:
        """Generate process evidence table"""
        if not procs:
            return '<p style="text-align:center;padding:40px;color:var(--text3)">لم يتم اكتشاف عمليات مشبوهة</p>'
        
        html = '<div class="evidence-table-wrap"><table class="evidence-table"><thead><tr><th>اسم العملية</th><th>PID / PPID</th><th>مسار التشغيل</th><th>درجة الخطورة</th></tr></thead><tbody>'
        
        for p in procs[:15]:
            name = p.get("name", "-")
            pid = p.get("pid", "-")
            ppid = p.get("ppid", "-")
            path = p.get("path", p.get("command_line", "-"))[:80]
            risk = p.get("risk", "medium")
            
            risk_class = "critical" if risk in ["critical", "حرج"] else ("high" if risk in ["high", "عالٍ"] else "medium")
            risk_label = "حرج" if risk in ["critical", "حرج"] else ("عالٍ" if risk in ["high", "عالٍ"] else "متوسط")
            
            html += f"""
             <tr>
               <td><div class="proc-name">{name}</div></td>
               <td><div class="proc-pid">{pid}</div><div style="font-size:11px;color:#94a3b8">↑ {ppid}</div></td>
              <td class="proc-path">{path}</td>
              <td><span class="risk-pill {risk_class}">{risk_label}</span></td>
             </tr>
            """
        
        html += '</tbody></table></div>'
        return html

    def _generate_network(self, conns: list, indicators: dict = None) -> str:
        """Generate network evidence table"""
        if not conns:
            return '<p style="text-align:center;padding:40px;color:var(--text3)">لم يتم اكتشاف اتصالات مشبوهة</p>'
        
        html = '<div class="evidence-table-wrap"><table class="evidence-table"><thead><tr><th>العملية</th><th>العنوان المحلي</th><th>العنوان البعيد</th><th>البروتوكول</th><th>الخطورة</th></tr></thead><tbody>'
        
        for c in conns[:10]:
            proc = c.get("process_name", "-")
            local = f"{c.get('local_address', '-')}:{c.get('local_port', '-')}"
            remote = f"{c.get('remote_address', '-')}:{c.get('remote_port', '-')}"
            proto = c.get("protocol", "TCP")
            risk = c.get("risk", "high")
            
            risk_class = "critical" if risk in ["critical", "حرج"] else ("high" if risk in ["high", "عالٍ"] else "medium")
            risk_label = "حرج" if risk in ["critical", "حرج"] else ("عالٍ" if risk in ["high", "عالٍ"] else "متوسط")
            
            html += f"""
             <tr>
               <td><strong>{proc}</strong></td>
              <td style="font-family:'JetBrains Mono',monospace;font-size:12px">{local}</td>
              <td style="font-family:'JetBrains Mono',monospace;font-size:12px;color:#ef4444">{remote}</td>
              <td>{proto}</td>
              <td><span class="risk-pill {risk_class}">{risk_label}</span></td>
             </tr>
            """
        
        html += '</tbody></table></div>'
        return html

    def _generate_recommendations(self, level: str, indicators: dict) -> str:
        """Generate prioritized recommendations"""
        recs = []
        
        # Urgent recommendations for critical/high risk
        if level in ["critical", "high"]:
            recs.append(("عزل الجهاز عن الشبكة فوراً", "افصل كابل الشبكة وأوقف الـ Wi-Fi. كل دقيقة تأخير قد تعني انتشار أوسع.", "urgent"))
            recs.append(("تغيير كلمات المرور من جهاز آمن", "غيّر كلمات مرور جميع الحسابات (خاصة Administrator) من جهاز آخر غير مصاب.", "urgent"))
            recs.append(("إبلاغ فريق الأمن السيبراني", "أخطر فريق الأمن فوراً لبدء التحقيق الرسمي وحفظ الأدلة.", "urgent"))
        
        # Indicator-specific recommendations
        if indicators.get("c2"):
            recs.append(("حظر العناوين المشبوهة على الجدار الناري", "أضف عناوين IP الواردة في التقرير إلى قائمة الحظر في الـ Firewall.", "important"))
        
        if indicators.get("persistence"):
            recs.append(("إزالة آليات البدء التلقائي", "راجع وحذف جميع المدخلات المشبوهة من سجل النظام وقوائم بدء التشغيل.", "important"))
        
        if indicators.get("credential"):
            recs.append(("إعادة تعيين كلمات المرور لجميع المستخدمين", "افترض أن جميع كلمات المرور قد تم اختراقها وقم بتغييرها.", "important"))
        
        # General recommendations
        recs.append(("تحليل الذاكرة بأدوات متخصصة", "استخدم Volatility أو Rekall لتحليل أعمق وتأكيد النتائج.", "normal"))
        recs.append(("إعادة بناء النظام من نسخة نظيفة", "في حالات الاختراق الشديد، الأسلم هو إعادة تثبيت النظام من الصفر.", "normal"))
        recs.append(("المراقبة المستمرة بعد المعالجة", "بعد معالجة الجهاز، راقبه مستمراً لمدة 30 يوماً للتأكد من عدم وجود بقايا خفية.", "normal"))
        
        html = '<div class="rec-grid">'
        
        for i, (title, desc, urgency) in enumerate(recs, 1):
            urgent_class = "urgent" if urgency == "urgent" else ("important" if urgency == "important" else "")
            urgent_badge = '<div class="rec-urgent-badge">⚡ إجراء عاجل</div>' if urgency == "urgent" else ''
            
            html += f"""
            <div class="rec-card {urgent_class}">
              <div class="rec-num">{i}</div>
              <div>
                <div class="rec-title">{title}</div>
                <div class="rec-body">{desc}</div>
                {urgent_badge}
              </div>
            </div>
            """
        
        html += '</div>'
        return html

    def get_context(self) -> dict:
        """Return analysis context for external use"""
        indicators = self._extract_indicators(self.data)
        
        return {
            "metadata": self.meta,
            "indicators": indicators,
            "total_indicators": sum(len(v) for v in indicators.values()),
            "risk_level": self.meta.get("risk_level", "low"),
            "risk_score": int(self.meta.get("overall_risk_score", 0)),
            "attack_chains": self.data.get("attack_chains", []),
            "processes": self.data.get("processes", []),
            "network": self.data.get("network_connections", []),
            "timeline": self.data.get("timeline_events", []),
            "suspicious_processes": self._get_suspicious_processes(self.data.get("processes", []), indicators),
            "suspicious_connections": self._get_suspicious_connections(self.data.get("network_connections", []), indicators),
        }