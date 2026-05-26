import json
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
from jinja2 import Template


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>API Fuzzing 测试报告</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #1a1a2e; color: #e0e0e0; line-height: 1.6; }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 30px; border-radius: 12px; margin-bottom: 30px; }
        .header h1 { font-size: 28px; margin-bottom: 10px; color: white; }
        .header .subtitle { font-size: 14px; opacity: 0.9; }
        .header .timestamp { font-size: 12px; opacity: 0.8; margin-top: 10px; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }
        .stat-card { background: #16213e; padding: 25px; border-radius: 10px; text-align: center; border: 1px solid #0f3460; }
        .stat-card .label { font-size: 14px; color: #888; margin-bottom: 10px; }
        .stat-card .value { font-size: 32px; font-weight: bold; }
        .stat-card.critical .value { color: #ff4757; }
        .stat-card.high .value { color: #ff6b81; }
        .stat-card.medium .value { color: #ffa502; }
        .stat-card.low .value { color: #70a1ff; }
        .stat-card.info .value { color: #7bed9f; }
        .section { background: #16213e; border-radius: 12px; padding: 25px; margin-bottom: 25px; border: 1px solid #0f3460; }
        .section h2 { font-size: 20px; margin-bottom: 20px; color: #e94560; padding-bottom: 10px; border-bottom: 2px solid #0f3460; }
        .finding { background: #1a1a2e; border-left: 4px solid; padding: 20px; margin-bottom: 15px; border-radius: 8px; }
        .finding.critical { border-color: #ff4757; }
        .finding.high { border-color: #ff6b81; }
        .finding.medium { border-color: #ffa502; }
        .finding.low { border-color: #70a1ff; }
        .finding.info { border-color: #7bed9f; }
        .finding-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
        .finding-type { font-weight: bold; font-size: 16px; }
        .finding-severity { padding: 4px 12px; border-radius: 4px; font-size: 12px; font-weight: bold; text-transform: uppercase; }
        .severity-critical { background: #ff4757; color: white; }
        .severity-high { background: #ff6b81; color: white; }
        .severity-medium { background: #ffa502; color: #1a1a2e; }
        .severity-low { background: #70a1ff; color: #1a1a2e; }
        .severity-info { background: #7bed9f; color: #1a1a2e; }
        .finding-description { margin-bottom: 10px; color: #bbb; }
        .finding-details { font-size: 13px; }
        .finding-details div { margin: 5px 0; }
        .finding-details .label { color: #888; display: inline-block; width: 130px; }
        .code-block { background: #0f0f23; padding: 10px; border-radius: 6px; font-family: monospace; font-size: 12px; overflow-x: auto; margin-top: 10px; word-break: break-all; }
        .category-summary { display: flex; flex-wrap: wrap; gap: 15px; }
        .category-badge { background: #0f3460; padding: 10px 20px; border-radius: 20px; display: flex; align-items: center; gap: 10px; }
        .category-name { font-weight: bold; }
        .category-count { background: #e94560; padding: 2px 10px; border-radius: 10px; font-size: 12px; }
        .endpoint-item { background: #1a1a2e; padding: 15px; margin-bottom: 10px; border-radius: 8px; display: flex; justify-content: space-between; }
        .endpoint-method { padding: 3px 10px; border-radius: 4px; font-weight: bold; font-size: 12px; margin-right: 10px; }
        .method-GET { background: #2ed573; color: #1a1a2e; }
        .method-POST { background: #ffa502; color: #1a1a2e; }
        .method-PUT { background: #70a1ff; color: #1a1a2e; }
        .method-DELETE { background: #ff4757; color: white; }
        .method-PATCH { background: #a55eea; color: white; }
        .table { width: 100%; border-collapse: collapse; }
        .table th, .table td { padding: 12px; text-align: left; border-bottom: 1px solid #0f3460; }
        .table th { background: #0f3460; font-weight: bold; }
        .progress-bar { height: 10px; background: #0f3460; border-radius: 5px; overflow: hidden; }
        .progress-fill { height: 100%; background: linear-gradient(90deg, #e94560, #ffa502); transition: width 0.3s; }
        .footer { text-align: center; padding: 20px; color: #888; font-size: 12px; }
        .empty-state { text-align: center; padding: 40px; color: #888; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ API Fuzzing 安全测试报告</h1>
            <div class="subtitle">自动化API安全测试与漏洞扫描结果</div>
            <div class="timestamp">报告生成时间: {{ timestamp }}</div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="label">总请求数</div>
                <div class="value">{{ stats.total_requests }}</div>
            </div>
            <div class="stat-card">
                <div class="label">发现问题</div>
                <div class="value">{{ stats.total_findings }}</div>
            </div>
            <div class="stat-card critical">
                <div class="label">严重</div>
                <div class="value">{{ stats.by_severity.critical }}</div>
            </div>
            <div class="stat-card high">
                <div class="label">高危</div>
                <div class="value">{{ stats.by_severity.high }}</div>
            </div>
            <div class="stat-card medium">
                <div class="label">中危</div>
                <div class="value">{{ stats.by_severity.medium }}</div>
            </div>
            <div class="stat-card low">
                <div class="label">低危</div>
                <div class="value">{{ stats.by_severity.low }}</div>
            </div>
        </div>

        <div class="section">
            <h2>📊 漏洞分类统计</h2>
            <div class="category-summary">
                {% for category, count in stats.by_category.items() %}
                <div class="category-badge">
                    <span class="category-name">{{ category }}</span>
                    <span class="category-count">{{ count }}</span>
                </div>
                {% endfor %}
            </div>
        </div>

        <div class="section">
            <h2>🎯 受影响端点</h2>
            {% if stats.by_endpoint %}
            <table class="table">
                <thead>
                    <tr>
                        <th>端点</th>
                        <th>问题数</th>
                    </tr>
                </thead>
                <tbody>
                    {% for endpoint, count in stats.by_endpoint.items() %}
                    <tr>
                        <td>{{ endpoint }}</td>
                        <td>{{ count }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty-state">暂无端点数据</div>
            {% endif %}
        </div>

        <div class="section">
            <h2>🔍 详细发现</h2>
            {% if findings %}
                {% for finding in findings %}
                <div class="finding {{ finding.severity }}">
                    <div class="finding-header">
                        <span class="finding-type">{{ finding.type }}</span>
                        <span class="finding-severity severity-{{ finding.severity }}">{{ finding.severity }}</span>
                    </div>
                    <div class="finding-description">{{ finding.description }}</div>
                    <div class="finding-details">
                        <div><span class="label">分类:</span> {{ finding.category }}</div>
                        <div><span class="label">端点:</span> <span class="endpoint-method method-{{ finding.endpoint_method | upper }}">{{ finding.endpoint_method | upper }}</span>{{ finding.endpoint_path }}</div>
                        <div><span class="label">参数:</span> {{ finding.parameter_name or 'N/A' }}</div>
                        <div><span class="label">状态码:</span> {{ finding.status_code }}</div>
                        <div><span class="label">响应时间:</span> {{ "%.2f"|format(finding.response_time) }}ms</div>
                        <div><span class="label">Payload:</span></div>
                        <div class="code-block">{{ finding.payload | truncate(300, True) }}</div>
                        {% if finding.evidence %}
                        <div><span class="label">证据:</span></div>
                        <div class="code-block">{{ finding.evidence | truncate(300, True) }}</div>
                        {% endif %}
                    </div>
                </div>
                {% endfor %}
            {% else %}
            <div class="empty-state">
                <p>🎉 未发现安全漏洞</p>
                <p>但建议持续进行安全测试以确保API安全性</p>
            </div>
            {% endif %}
        </div>

        <div class="footer">
            <p>API Fuzzer v1.0 | 报告生成于 {{ timestamp }}</p>
            <p>本报告仅供安全测试参考，请在合法授权范围内使用</p>
        </div>
    </div>
</body>
</html>"""


class ReportGenerator:
    def __init__(self, output_dir: str = 'reports'):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate_json_report(
        self,
        summary: Dict[str, Any],
        findings: List,
        config: Dict[str, Any] = None
    ) -> str:
        report = {
            'metadata': {
                'generated_at': datetime.now().isoformat(),
                'tool': 'API Fuzzer',
                'version': '1.0',
                'config': config or {}
            },
            'summary': {
                'total_requests': summary.get('total_requests', 0),
                'total_findings': summary.get('total_findings', 0),
                'by_severity': summary.get('by_severity', {}),
                'by_category': summary.get('by_category', {}),
                'by_endpoint': summary.get('by_endpoint', {})
            },
            'findings': [
                {
                    'type': f.type,
                    'severity': f.severity,
                    'description': f.description,
                    'evidence': f.evidence,
                    'category': f.category,
                    'request_url': f.request_url,
                    'request_method': f.request_method,
                    'status_code': f.status_code,
                    'response_time': f.response_time,
                    'payload': str(f.payload)[:500],
                    'payload_type': f.payload_type,
                    'parameter_name': f.parameter_name,
                    'endpoint_path': f.endpoint_path,
                    'endpoint_method': f.endpoint_method
                }
                for f in findings
            ]
        }

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'fuzzing_report_{timestamp}.json'
        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        return filepath

    def generate_html_report(
        self,
        summary: Dict[str, Any],
        findings: List,
        config: Dict[str, Any] = None
    ) -> str:
        findings_data = [
            {
                'type': f.type,
                'severity': f.severity,
                'description': f.description,
                'evidence': f.evidence,
                'category': f.category,
                'request_url': f.request_url,
                'request_method': f.request_method,
                'status_code': f.status_code,
                'response_time': f.response_time,
                'payload': str(f.payload)[:500],
                'payload_type': f.payload_type,
                'parameter_name': f.parameter_name,
                'endpoint_path': f.endpoint_path,
                'endpoint_method': f.endpoint_method
            }
            for f in findings
        ]

        template = Template(HTML_TEMPLATE)

        html_content = template.render(
            timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            stats={
                'total_requests': summary.get('total_requests', 0),
                'total_findings': summary.get('total_findings', 0),
                'by_severity': summary.get('by_severity', {}),
                'by_category': summary.get('by_category', {}),
                'by_endpoint': summary.get('by_endpoint', {})
            },
            findings=findings_data
        )

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'fuzzing_report_{timestamp}.html'
        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)

        return filepath

    def generate_reports(
        self,
        summary: Dict[str, Any],
        findings: List,
        config: Dict[str, Any] = None
    ) -> Dict[str, str]:
        json_path = self.generate_json_report(summary, findings, config)
        html_path = self.generate_html_report(summary, findings, config)

        return {
            'json': json_path,
            'html': html_path
        }
