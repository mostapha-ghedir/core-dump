"""
Report Generator Module
=======================
Generates HTML reports from analysis data.
"""

import base64
import io
from datetime import datetime
from typing import Dict, Any, List
from jinja2 import Template

# Try importing matplotlib for charts
try:
    import matplotlib.pyplot as plt
    import matplotlib
    matplotlib.use('Agg')  # Non-interactive backend
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

from .template import HTML_TEMPLATE

class ReportGenerator:
    def __init__(self, analysis_data: Dict[str, Any], metadata: Dict[str, Any]):
        self.data = analysis_data
        self.meta = metadata

    def generate_html(self) -> str:
        """Generate full HTML report"""
        
        # Prepare data context for template
        context = self._prepare_context()
        
        # Generate charts if possible
        if HAS_MATPLOTLIB:
            context['charts'] = self._generate_charts()
        
        # Render template
        template = Template(HTML_TEMPLATE)
        return template.render(**context)

    def _prepare_context(self) -> Dict[str, Any]:
        """Extract and organize data for the report"""
        
        # Extract lists safely
        processes = self.data.get("processes", [])
        network = self.data.get("network_connections", [])
        entropy = self.data.get("entropy_regions", [])
        
        # Filter suspicious items
        suspicious_procs = [
            p for p in processes 
            if self._is_suspicious_process(p)
        ]
        
        suspicious_net = [
            n for n in network 
            if n.get("remote_port") in [4444, 31337, 1337, 6667, 8080] 
            or (n.get("remote_address") and not n.get("remote_address", "").startswith(("192.168", "10.", "127.", "172.")))
        ]
        
        high_entropy = [
            r for r in entropy 
            if r.get("entropy", 0) > 7.0
        ]

        # Threat summary
        threat_summary = self.data.get("threat_summary", {})
        
        return {
            "analysis_id": self.meta.get("id"),
            "analysis_name": self.meta.get("analysis_name"),
            "created_at": self.meta.get("created_at"),
            "filename": self.meta.get("original_filename"),
            "file_size": f"{self.meta.get('file_size', 0):,}",
            "duration": self.meta.get("duration_seconds"),
            "analysis_type": self.meta.get("analysis_type"),
            
            "risk_score": int(self.meta.get("overall_risk_score", 0)),
            "risk_level": self.meta.get("risk_level", "Low"),
            
            "total_processes": len(processes),
            "total_network": len(network),
            
            "suspicious_processes": suspicious_procs[:20],  # Limit to top 20
            "suspicious_network": suspicious_net[:20],
            "high_entropy": high_entropy[:20],
            
            "threats": self._extract_threats(),
            "year": datetime.now().year
        }

    def _is_suspicious_process(self, proc: Dict) -> bool:
        """Simple heuristic for report highlighting"""
        name = (proc.get("name") or "").lower()
        cmd = (proc.get("command_line") or "").lower()
        suspicious_names = ["mimikatz", "powershell", "cmd", "netcat", "ncat"]
        
        if any(s in name for s in suspicious_names):
            return True
        if "-enc" in cmd or "hidden" in cmd:
            return True
        return False

    def _extract_threats(self) -> List[Dict]:
        """Extract threats from AI results or raw indicators"""
        # This tries to adapt based on available data structure
        threats = []
        
        # If AI results are merged in data
        if "threats_detected" in self.data:
            for t in self.data["threats_detected"]:
                threats.append({
                    "category": t.get("category"),
                    "description": t.get("description"),
                    "severity": "High" # Assumed
                })
        
        return threats

    def _generate_charts(self) -> List[str]:
        """Generate base64 encoded charts"""
        charts = []
        
        # 1. Process vs Suspicious Pie Chart
        try:
            total = len(self.data.get("processes", []))
            suspicious = len([p for p in self.data.get("processes", []) if self._is_suspicious_process(p)])
            normal = max(0, total - suspicious)
            
            if total > 0:
                plt.figure(figsize=(6, 4))
                plt.pie([normal, suspicious], labels=['Normal', 'Suspicious'], 
                       colors=['#27ae60', '#e74c3c'], autopct='%1.1f%%')
                plt.title('Process Analysis')
                charts.append(self._fig_to_base64(plt))
        except Exception as e:
            print(f"Chart error: {e}")

        # 2. Network Connections Bar Chart
        try:
            net = self.data.get("network_connections", [])
            states = {}
            for n in net:
                state = n.get("state", "UNKNOWN")
                states[state] = states.get(state, 0) + 1
            
            if states:
                plt.figure(figsize=(8, 4))
                plt.bar(states.keys(), states.values(), color='#3498db')
                plt.title('Network Connection States')
                plt.xticks(rotation=45)
                plt.tight_layout()
                charts.append(self._fig_to_base64(plt))
        except Exception as e:
            print(f"Chart error: {e}")
            
        return charts

    def _fig_to_base64(self, plt_obj) -> str:
        img = io.BytesIO()
        plt_obj.savefig(img, format='png', bbox_inches='tight')
        img.seek(0)
        plt_obj.close()
        return base64.b64encode(img.getvalue()).decode()