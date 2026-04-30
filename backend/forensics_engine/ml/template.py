"""
backend/forensics_engine/ml/template.py
"""

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <title>تقرير التحليل الجنائي - {{ analysis_name }}</title>
    <style>
        :root {
            --primary: #2c3e50;
            --secondary: #34495e;
            --accent: #3498db;
            --danger: #e74c3c;
            --warning: #f39c12;
            --success: #27ae60;
            --light: #ecf0f1;
            --dark: #2c3e50;
        }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #f5f6fa;
            color: #333;
            margin: 0;
            padding: 20px;
            line-height: 1.6;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 40px;
            box-shadow: 0 0 20px rgba(0,0,0,0.1);
            border-radius: 8px;
        }
        /* Header */
        header {
            border-bottom: 3px solid var(--accent);
            padding-bottom: 20px;
            margin-bottom: 30px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .header-info h1 { margin: 0; color: var(--primary); }
        .header-meta { text-align: left; font-size: 0.9em; color: #7f8c8d; }
        
        /* Risk Banner */
        .risk-banner {
            background: var(--light);
            padding: 20px;
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: space-around;
            margin-bottom: 30px;
            border: 1px solid #ddd;
        }
        .risk-score {
            font-size: 2.5em;
            font-weight: bold;
            color: var(--danger);
        }
        .risk-level {
            padding: 5px 15px;
            border-radius: 20px;
            color: white;
            font-weight: bold;
            text-transform: uppercase;
        }
        .level-low { background-color: var(--success); }
        .level-medium { background-color: var(--warning); }
        .level-high { background-color: var(--danger); }
        .level-critical { background-color: darkred; }

        /* Sections */
        section { margin-bottom: 40px; }
        h2 {
            color: var(--secondary);
            border-right: 5px solid var(--accent);
            padding-right: 15px;
            margin-bottom: 20px;
        }
        
        /* Tables */
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
            font-size: 0.9em;
        }
        th, td {
            padding: 12px;
            text-align: right;
            border-bottom: 1px solid #ddd;
        }
        th {
            background-color: var(--primary);
            color: white;
        }
        tr:hover { background-color: #f1f1f1; }
        
        /* Charts Grid */
        .charts-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
            margin-bottom: 30px;
        }
        .chart-box {
            background: white;
            padding: 15px;
            border: 1px solid #eee;
            border-radius: 8px;
            text-align: center;
        }
        .chart-box img { max-width: 100%; height: auto; }

        /* Badges */
        .badge {
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 0.8em;
            color: white;
        }
        .bg-red { background-color: var(--danger); }
        .bg-orange { background-color: var(--warning); }
        .bg-green { background-color: var(--success); }
        
        /* Footer */
        footer {
            text-align: center;
            margin-top: 50px;
            padding-top: 20px;
            border-top: 1px solid #eee;
            color: #7f8c8d;
            font-size: 0.8em;
        }
        
        @media print {
            body { background: white; }
            .container { box-shadow: none; padding: 0; }
            .no-print { display: none; }
        }
    </style>
</head>
<body>
    <!-- زر الطباعة/التحميل العائم (يختفي عند الطباعة) -->
    <div class="no-print" style="position: fixed; bottom: 30px; left: 30px; z-index: 1000;">
        <button onclick="window.print()" style="background: #e74c3c; color: white; border: none; padding: 12px 25px; border-radius: 50px; font-size: 1em; font-weight: bold; cursor: pointer; box-shadow: 0 4px 15px rgba(0,0,0,0.3); display: flex; align-items: center; gap: 10px; transition: transform 0.2s;">
            <span>📥</span> تحميل PDF / طباعة
        </button>
    </div>

    <div class="container">
        <header>
            <div class="header-info">
                <h1>تقرير التحليل الجنائي للذاكرة</h1>
                <p>Memory Forensics Analysis Report</p>
            </div>
            <div class="header-meta">
                <p><strong>رقم التحليل:</strong> #{{ analysis_id }}</p>
                <p><strong>تاريخ الإنشاء:</strong> {{ created_at }}</p>
                <p><strong>اسم الملف:</strong> {{ filename }}</p>
            </div>
        </header>

        <!-- Risk Summary -->
        <div class="risk-banner">
            <div style="text-align: center;">
                <h3>مستوى الخطر العام</h3>
                <span class="risk-level level-{{ risk_level|lower }}">{{ risk_level }}</span>
            </div>
            <div style="text-align: center;">
                <h3>نقاط الخطر</h3>
                <span class="risk-score">{{ risk_score }} / 100</span>
            </div>
            <div style="text-align: center;">
                <h3>مدة التحليل</h3>
                <span>{{ duration }} ثانية</span>
            </div>
        </div>

        <!-- Charts -->
        {% if charts %}
        <section>
            <h2>📊 الرسوم البيانية</h2>
            <div class="charts-grid">
                {% for chart in charts %}
                <div class="chart-box">
                    <img src="data:image/png;base64,{{ chart }}" alt="Analysis Chart">
                </div>
                {% endfor %}
            </div>
        </section>
        {% endif %}

        <!-- System Info -->
        <section>
            <h2>🖥️ معلومات النظام والملف</h2>
            <table>
                <tr><th>نوع التحليل</th><td>{{ analysis_type }}</td></tr>
                <tr><th>حجم الملف</th><td>{{ file_size }} bytes</td></tr>
                <tr><th>إجمالي العمليات</th><td>{{ total_processes }}</td></tr>
                <tr><th>إجمالي الاتصالات</th><td>{{ total_network }}</td></tr>
            </table>
        </section>

        <!-- Threat Indicators -->
        {% if threats %}
        <section>
            <h2>⚠️ مؤشرات التهديد المكتشفة</h2>
            <table>
                <thead>
                    <tr>
                        <th>النوع</th>
                        <th>الوصف</th>
                        <th>الخطورة</th>
                    </tr>
                </thead>
                <tbody>
                    {% for threat in threats %}
                    <tr>
                        <td>{{ threat.category }}</td>
                        <td>{{ threat.description }}</td>
                        <td><span class="badge bg-red">{{ threat.severity }}</span></td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </section>
        {% endif %}

        <!-- Suspicious Processes -->
        {% if suspicious_processes %}
        <section>
            <h2>👥 العمليات المشبوهة</h2>
            <table>
                <thead>
                    <tr>
                        <th>PID</th>
                        <th>الاسم</th>
                        <th>المسار / الأمر</th>
                        <th>السبب</th>
                    </tr>
                </thead>
                <tbody>
                    {% for proc in suspicious_processes %}
                    <tr>
                        <td>{{ proc.pid }}</td>
                        <td><strong>{{ proc.name }}</strong></td>
                        <td style="word-break: break-all; font-family: monospace;">{{ proc.cmdline or proc.path }}</td>
                        <td><span class="badge bg-orange">Suspicious</span></td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </section>
        {% endif %}

        <!-- Network Connections -->
        {% if suspicious_network %}
        <section>
            <h2>🌐 اتصالات الشبكة المشبوهة</h2>
            <table>
                <thead>
                    <tr>
                        <th>العملية</th>
                        <th>العنوان المحلي</th>
                        <th>العنوان البعيد</th>
                        <th>الحالة</th>
                    </tr>
                </thead>
                <tbody>
                    {% for conn in suspicious_network %}
                    <tr>
                        <td>{{ conn.pid }}</td>
                        <td>{{ conn.local_address }}:{{ conn.local_port }}</td>
                        <td style="color: var(--danger); font-weight: bold;">{{ conn.remote_address }}:{{ conn.remote_port }}</td>
                        <td>{{ conn.state }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </section>
        {% endif %}

        <!-- High Entropy -->
        {% if high_entropy %}
        <section>
            <h2>🔬 مناطق الذاكرة عالية الإنتروبيا (تشفير/تغليف)</h2>
            <table>
                <thead>
                    <tr>
                        <th>PID</th>
                        <th>العنوان</th>
                        <th>الحجم</th>
                        <th>الإنتروبيا</th>
                    </tr>
                </thead>
                <tbody>
                    {% for region in high_entropy %}
                    <tr>
                        <td>{{ region.pid }}</td>
                        <td>{{ region.base_address }}</td>
                        <td>{{ region.size }}</td>
                        <td><span class="badge bg-red">{{ "%.2f"|format(region.entropy) }}</span></td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </section>
        {% endif %}

        <footer>
            <p>تم إنشاء هذا التقرير آلياً بواسطة نظام التحليل الجنائي للذاكرة</p>
            <p>&copy; {{ year }} Memory Forensics System</p>
        </footer>
    </div>
</body>
</html>
"""