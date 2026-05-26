import re
import json
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field


SQL_ERROR_PATTERNS = [
    r'(?i)sql\s+syntax',
    r'(?i)mysql\s+fetch',
    r'(?i)ora-\d+',
    r'(?i)sqlserver.*error',
    r'(?i)postgresql.*error',
    r'(?i)sqlite.*error',
    r'(?i)sql\s+error',
    r'(?i)sqlstate',
    r'(?i)mysql.*error',
    r'(?i)mariadb.*error',
    r'(?i)odbc.*sql',
    r'(?i)db2.*sql',
    r'(?i)mongo.*error',
    r'(?i)duplicate.*column',
    r'(?i)unknown.*column',
    r'(?i)no.*database.*selected',
    r'(?i)table.*doesn\'t\s+exist',
    r'(?i)column.*not\s+found',
    r'(?i)syntax.*error.*near',
    r'(?i)unclosed.*quotation',
    r'(?i)unterminated.*string',
    r'(?i)invalid.*identifier',
]

STACK_TRACE_PATTERNS = [
    r'(?i)java\.lang\.\w+Exception',
    r'(?i)java\.lang\.\w+Error',
    r'(?i)javax\.\w+\.\w+Exception',
    r'(?i)org\.springframework',
    r'(?i)org\.apache\.\w+',
    r'(?i)com\.sun\.\w+',
    r'(?i)Traceback\s+\(most\s+recent\s+call\s+last\)',
    r'(?i)File\s+".*",\s+line\s+\d+',
    r'(?i)in\s+\w+\s+\(.*\)',
    r'(?i)System\.StackOverflowException',
    r'(?i)System\.\w+Exception',
    r'(?i)Microsoft\.\w+\.\w+Exception',
    r'(?i)at\s+\w+\.\w+\(.*\)',
    r'(?i)in\s+\w+\.cs:line\s+\d+',
    r'(?i)---\s+End\s+of\s+stack\s+trace',
    r'(?i)Internal\s+Server\s+Error',
    r'(?i)Unhandled\s+Exception',
    r'(?i)Runtime\s+Error',
    r'(?i)Segmentation\s+fault',
    r'(?i)core\s+dumped',
    r'(?i)\w+\s+at\s+0x[0-9a-fA-F]+',
    r'(?i)Call\s+stack:',
    r'(?i)Stack\s+Trace:',
]

SENSITIVE_INFO_PATTERNS = [
    r'(?i)password\s*[:=]\s*["\']?\w+',
    r'(?i)secret\s*[:=]\s*["\']?\w+',
    r'(?i)api[_-]?key\s*[:=]\s*["\']?\w+',
    r'(?i)access[_-]?key\s*[:=]\s*["\']?\w+',
    r'(?i)private[_-]?key\s*[:=]\s*["\']?\w+',
    r'(?i)token\s*[:=]\s*["\']?\w+',
    r'(?i)aws[_-]?access[_-]?key',
    r'(?i)aws[_-]?secret[_-]?key',
    r'(?i)-----BEGIN\s+RSA\s+PRIVATE\s+KEY-----',
    r'(?i)-----BEGIN\s+PRIVATE\s+KEY-----',
    r'(?i)AKIA[0-9A-Z]{16}',
    r'(?i)AIza[0-9A-Za-z\-_]{35}',
    r'(?i)\b\d{3}-\d{2}-\d{4}\b',
    r'(?i)\b(?:\d[ -]*?){13,16}\b',
    r'(?i)(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})',
    r'(?i)root:.*@',
    r'(?i)admin:.*@',
    r'(?i)jdbc:[a-z]+://[^\s"\']+',
    r'(?i)mongodb://[^\s"\']+',
    r'(?i)redis://[^\s"\']+',
    r'(?i)amqp://[^\s"\']+',
]

DATABASE_INFO_PATTERNS = [
    r'(?i)database\s+name',
    r'(?i)database\s+version',
    r'(?i)dbms\s+version',
    r'(?i)@@version',
    r'(?i)version\(\)',
    r'(?i)current_user',
    r'(?i)current_database',
    r'(?i)select\s+@@',
    r'(?i)show\s+databases',
    r'(?i)information_schema',
]

SERVER_INFO_PATTERNS = [
    r'(?i)Apache/\d+\.\d+',
    r'(?i)nginx/\d+\.\d+',
    r'(?i)Microsoft-IIS/\d+\.\d+',
    r'(?i)PHP/\d+\.\d+',
    r'(?i)ASP\.NET',
    r'(?i)Tomcat/\d+\.\d+',
    r'(?i)Jetty/\d+\.\d+',
    r'(?i)Express',
    r'(?i)Django',
    r'(?i)Rails',
    r'(?i)Laravel',
    r'(?i)Spring\s+Framework',
    r'(?i)\.NET\s+Framework',
    r'(?i)Node\.js',
    r'(?i)Python/\d+\.\d+',
    r'(?i)Ruby/\d+\.\d+',
    r'(?i)Java/\d+\.\d+',
]

PATH_TRAVERSAL_INDICATORS = [
    r'(?i)root:[x*]:0:0:',
    r'(?i)/bin/bash',
    r'(?i)daemon:[x*]:1:1:',
    r'(?i)nobody:[x*]:',
    r'(?i)program\s+files',
    r'(?i)windows\\system32',
    r'(?i)boot\.ini',
    r'(?i)win\.ini',
]

XSS_REFLECTED_PATTERNS = [
    r'<script[^>]*>.*?</script>',
    r'alert\s*\(',
    r'onerror\s*=',
    r'onload\s*=',
    r'onclick\s*=',
    r'onmouseover\s*=',
    r'onfocus\s*=',
    r'eval\s*\(',
    r'document\.cookie',
    r'window\.location',
    r'innerHTML',
]


@dataclass
class Finding:
    type: str
    severity: str
    description: str
    evidence: str
    category: str
    request_url: str
    request_method: str
    status_code: int
    response_time: float
    payload: Any
    payload_type: str
    parameter_name: str = ''
    endpoint_path: str = ''
    endpoint_method: str = ''


SEVERITY_LEVELS = {
    'critical': 4,
    'high': 3,
    'medium': 2,
    'low': 1,
    'info': 0
}


class ResponseAnalyzer:
    def __init__(self):
        self.findings: List[Finding] = []
        self.analysis_stats = {
            'total_requests': 0,
            'total_findings': 0,
            'by_severity': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
            'by_category': {},
            'by_endpoint': {}
        }

    def analyze_responses(self, responses: List) -> List[Finding]:
        self.findings = []

        for response in responses:
            self.analysis_stats['total_requests'] += 1
            findings = self._analyze_single_response(response)
            self.findings.extend(findings)

            for finding in findings:
                self.analysis_stats['total_findings'] += 1
                self.analysis_stats['by_severity'][finding.severity] = (
                    self.analysis_stats['by_severity'].get(finding.severity, 0) + 1
                )
                self.analysis_stats['by_category'][finding.category] = (
                    self.analysis_stats['by_category'].get(finding.category, 0) + 1
                )

                endpoint_key = f"{finding.endpoint_method.upper()} {finding.endpoint_path}"
                self.analysis_stats['by_endpoint'][endpoint_key] = (
                    self.analysis_stats['by_endpoint'].get(endpoint_key, 0) + 1
                )

        self._deduplicate_findings()
        return self.findings

    def _analyze_single_response(self, response) -> List[Finding]:
        findings = []

        if response.error:
            findings.append(Finding(
                type='request_error',
                severity='medium',
                description=f'Request failed: {response.error}',
                evidence=response.error_stack or response.error,
                category='error',
                request_url=response.request.url,
                request_method=response.request.method,
                status_code=response.status_code,
                response_time=response.response_time,
                payload=response.request.fuzz_payload,
                payload_type=response.request.fuzz_payload_type,
                parameter_name=response.request.parameter_name,
                endpoint_path=response.request.endpoint_path,
                endpoint_method=response.request.endpoint_method
            ))
            return findings

        if response.is_timeout:
            findings.append(Finding(
                type='timeout',
                severity='medium',
                description='Request timed out - potential DoS vulnerability',
                evidence=f'Request exceeded timeout threshold',
                category='timeout',
                request_url=response.request.url,
                request_method=response.request.method,
                status_code=response.status_code,
                response_time=response.response_time,
                payload=response.request.fuzz_payload,
                payload_type=response.request.fuzz_payload_type,
                parameter_name=response.request.parameter_name,
                endpoint_path=response.request.endpoint_path,
                endpoint_method=response.request.endpoint_method
            ))

        if response.status_code == 500:
            findings.append(Finding(
                type='internal_server_error',
                severity='high',
                description='Server returned 500 Internal Server Error - potential vulnerability',
                evidence=f'Status 500 with payload: {str(response.request.fuzz_payload)[:200]}',
                category='server_error',
                request_url=response.request.url,
                request_method=response.request.method,
                status_code=response.status_code,
                response_time=response.response_time,
                payload=response.request.fuzz_payload,
                payload_type=response.request.fuzz_payload_type,
                parameter_name=response.request.parameter_name,
                endpoint_path=response.request.endpoint_path,
                endpoint_method=response.request.endpoint_method
            ))

        if response.status_code == 502:
            findings.append(Finding(
                type='bad_gateway',
                severity='medium',
                description='Server returned 502 Bad Gateway',
                evidence='Upstream server error',
                category='server_error',
                request_url=response.request.url,
                request_method=response.request.method,
                status_code=response.status_code,
                response_time=response.response_time,
                payload=response.request.fuzz_payload,
                payload_type=response.request.fuzz_payload_type,
                parameter_name=response.request.parameter_name,
                endpoint_path=response.request.endpoint_path,
                endpoint_method=response.request.endpoint_method
            ))

        if response.status_code == 503:
            findings.append(Finding(
                type='service_unavailable',
                severity='low',
                description='Server returned 503 Service Unavailable',
                evidence='Service temporarily unavailable',
                category='server_error',
                request_url=response.request.url,
                request_method=response.request.method,
                status_code=response.status_code,
                response_time=response.response_time,
                payload=response.request.fuzz_payload,
                payload_type=response.request.fuzz_payload_type,
                parameter_name=response.request.parameter_name,
                endpoint_path=response.request.endpoint_path,
                endpoint_method=response.request.endpoint_method
            ))

        if response.status_code == 504:
            findings.append(Finding(
                type='gateway_timeout',
                severity='medium',
                description='Server returned 504 Gateway Timeout - potential performance issue',
                evidence='Gateway timeout',
                category='timeout',
                request_url=response.request.url,
                request_method=response.request.method,
                status_code=response.status_code,
                response_time=response.response_time,
                payload=response.request.fuzz_payload,
                payload_type=response.request.fuzz_payload_type,
                parameter_name=response.request.parameter_name,
                endpoint_path=response.request.endpoint_path,
                endpoint_method=response.request.endpoint_method
            ))

        response_body = response.response_body.lower()

        sql_findings = self._check_patterns(
            response_body, SQL_ERROR_PATTERNS, 'sql_injection',
            response, 'SQL error detected - possible injection vulnerability'
        )
        findings.extend(sql_findings)

        stack_findings = self._check_patterns(
            response_body, STACK_TRACE_PATTERNS, 'stack_trace',
            response, 'Stack trace exposed - information disclosure'
        )
        findings.extend(stack_findings)

        sensitive_findings = self._check_patterns(
            response_body, SENSITIVE_INFO_PATTERNS, 'sensitive_data',
            response, 'Sensitive information exposed in response'
        )
        findings.extend(sensitive_findings)

        db_info_findings = self._check_patterns(
            response_body, DATABASE_INFO_PATTERNS, 'database_info',
            response, 'Database information disclosed'
        )
        findings.extend(db_info_findings)

        server_info_findings = self._check_patterns(
            response_body, SERVER_INFO_PATTERNS, 'server_info',
            response, 'Server technology information disclosed'
        )
        findings.extend(server_info_findings)

        path_findings = self._check_patterns(
            response_body, PATH_TRAVERSAL_INDICATORS, 'path_traversal',
            response, 'Path traversal indicator found - possible file inclusion'
        )
        findings.extend(path_findings)

        xss_findings = self._check_reflected_xss(response)
        findings.extend(xss_findings)

        if response.response_time > 10000 and response.request.fuzz_category == 'sql_injection':
            findings.append(Finding(
                type='time_based_sql_injection',
                severity='high',
                description='Possible time-based SQL injection - delayed response',
                evidence=f'Response time: {response.response_time:.2f}ms',
                category='sql_injection',
                request_url=response.request.url,
                request_method=response.request.method,
                status_code=response.status_code,
                response_time=response.response_time,
                payload=response.request.fuzz_payload,
                payload_type=response.request.fuzz_payload_type,
                parameter_name=response.request.parameter_name,
                endpoint_path=response.request.endpoint_path,
                endpoint_method=response.request.endpoint_method
            ))

        return findings

    def _check_patterns(
        self,
        response_body: str,
        patterns: List[str],
        category: str,
        response,
        description: str
    ) -> List[Finding]:
        findings = []

        for pattern in patterns:
            matches = re.findall(pattern, response_body)
            if matches:
                severity = self._get_severity_for_category(category)
                findings.append(Finding(
                    type=category,
                    severity=severity,
                    description=description,
                    evidence=f'Pattern match: {matches[0][:200]}',
                    category=category,
                    request_url=response.request.url,
                    request_method=response.request.method,
                    status_code=response.status_code,
                    response_time=response.response_time,
                    payload=response.request.fuzz_payload,
                    payload_type=response.request.fuzz_payload_type,
                    parameter_name=response.request.parameter_name,
                    endpoint_path=response.request.endpoint_path,
                    endpoint_method=response.request.endpoint_method
                ))

        return findings

    def _check_reflected_xss(self, response) -> List[Finding]:
        findings = []

        if response.request.fuzz_payload is None:
            return findings

        payload_str = str(response.request.fuzz_payload).lower()
        response_body = response.response_body.lower()

        if response.request.fuzz_category == 'xss':
            for pattern in XSS_REFLECTED_PATTERNS:
                if re.search(pattern, response_body):
                    findings.append(Finding(
                        type='reflected_xss',
                        severity='high',
                        description='Reflected XSS - payload reflected in response',
                        evidence=f'XSS payload reflected: {str(response.request.fuzz_payload)[:200]}',
                        category='xss',
                        request_url=response.request.url,
                        request_method=response.request.method,
                        status_code=response.status_code,
                        response_time=response.response_time,
                        payload=response.request.fuzz_payload,
                        payload_type=response.request.fuzz_payload_type,
                        parameter_name=response.request.parameter_name,
                        endpoint_path=response.request.endpoint_path,
                        endpoint_method=response.request.endpoint_method
                    ))
                    break

        return findings

    def _get_severity_for_category(self, category: str) -> str:
        severity_map = {
            'sql_injection': 'critical',
            'stack_trace': 'high',
            'sensitive_data': 'high',
            'database_info': 'medium',
            'server_info': 'low',
            'path_traversal': 'high',
            'xss': 'high',
            'server_error': 'medium',
            'timeout': 'medium',
            'error': 'medium'
        }
        return severity_map.get(category, 'low')

    def _deduplicate_findings(self):
        seen = set()
        unique_findings = []

        for finding in self.findings:
            key = (
                finding.type,
                finding.endpoint_path,
                finding.endpoint_method,
                finding.parameter_name,
                finding.category
            )

            if key not in seen:
                seen.add(key)
                unique_findings.append(finding)

        self.findings = unique_findings

    def get_summary(self) -> Dict[str, Any]:
        return {
            'total_requests': self.analysis_stats['total_requests'],
            'total_findings': len(self.findings),
            'by_severity': dict(self.analysis_stats['by_severity']),
            'by_category': dict(self.analysis_stats['by_category']),
            'by_endpoint': dict(self.analysis_stats['by_endpoint']),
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
                for f in self.findings
            ]
        }
