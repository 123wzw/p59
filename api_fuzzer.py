#!/usr/bin/env python
# -*- coding: utf-8 -*-

import argparse
import sys
import os
import time
import json
from typing import Dict, Any, List

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    COLORS_AVAILABLE = True
except ImportError:
    COLORS_AVAILABLE = False

try:
    from tqdm import tqdm
    TQDM_AVAILABLE = True
except ImportError:
    TQDM_AVAILABLE = False

from openapi_parser import OpenAPIParser
from fuzzer import FuzzPayloadGenerator
from requester import RequestSender, FuzzTestGenerator, FuzzRequest
from analyzer import ResponseAnalyzer, Finding
from reporter import ReportGenerator


def print_banner():
    banner = r"""
    ╔═══════════════════════════════════════════════════════════════╗
    ║                    API Fuzzer v1.0                           ║
    ║              HTTP API 安全模糊测试工具                       ║
    ╚═══════════════════════════════════════════════════════════════╝
    """
    if COLORS_AVAILABLE:
        print(f"{Fore.CYAN}{banner}{Style.RESET_ALL}")
    else:
        print(banner)


def print_info(msg: str):
    if COLORS_AVAILABLE:
        print(f"{Fore.BLUE}[INFO]{Style.RESET_ALL} {msg}")
    else:
        print(f"[INFO] {msg}")


def print_success(msg: str):
    if COLORS_AVAILABLE:
        print(f"{Fore.GREEN}[SUCCESS]{Style.RESET_ALL} {msg}")
    else:
        print(f"[SUCCESS] {msg}")


def print_warning(msg: str):
    if COLORS_AVAILABLE:
        print(f"{Fore.YELLOW}[WARNING]{Style.RESET_ALL} {msg}")
    else:
        print(f"[WARNING] {msg}")


def print_error(msg: str):
    if COLORS_AVAILABLE:
        print(f"{Fore.RED}[ERROR]{Style.RESET_ALL} {msg}")
    else:
        print(f"[ERROR] {msg}")


def print_finding(finding: Finding):
    severity_colors = {
        'critical': Fore.RED,
        'high': Fore.LIGHTRED_EX,
        'medium': Fore.YELLOW,
        'low': Fore.CYAN,
        'info': Fore.WHITE
    }

    color = severity_colors.get(finding.severity, Fore.WHITE)
    severity_upper = finding.severity.upper()

    if COLORS_AVAILABLE:
        print(f"  {color}[{severity_upper}]{Style.RESET_ALL} {finding.description}")
        print(f"    端点: {finding.endpoint_method.upper()} {finding.endpoint_path}")
        if finding.parameter_name:
            print(f"    参数: {finding.parameter_name}")
        print(f"    状态码: {finding.status_code} | 响应时间: {finding.response_time:.2f}ms")
    else:
        print(f"  [{severity_upper}] {finding.description}")
        print(f"    端点: {finding.endpoint_method.upper()} {finding.endpoint_path}")
        if finding.parameter_name:
            print(f"    参数: {finding.parameter_name}")
        print(f"    状态码: {finding.status_code} | 响应时间: {finding.response_time:.2f}ms")


def parse_args():
    parser = argparse.ArgumentParser(
        description='API Fuzzer - HTTP API 安全模糊测试工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 基本用法
  python api_fuzzer.py -f openapi.yaml -u https://api.example.com

  # 自定义并发和速率限制
  python api_fuzzer.py -f swagger.json -u https://api.example.com -c 20 -r 15

  # 指定输出目录
  python api_fuzzer.py -f api.json -u https://api.example.com -o ./my_reports

  # 只测试特定端点
  python api_fuzzer.py -f openapi.yaml -u https://api.example.com --path /users

  # 添加自定义请求头
  python api_fuzzer.py -f openapi.yaml -u https://api.example.com -H "Authorization: Bearer token123"
        """
    )

    parser.add_argument(
        '-f', '--file',
        required=True,
        help='OpenAPI/Swagger 规范文件路径 (支持 JSON 和 YAML)'
    )

    parser.add_argument(
        '-u', '--url',
        required=True,
        help='目标 API 的基础 URL'
    )

    parser.add_argument(
        '-c', '--concurrency',
        type=int,
        default=10,
        help='并发请求数量 (默认: 10)'
    )

    parser.add_argument(
        '-r', '--rate-limit',
        type=float,
        default=10.0,
        help='每秒最大请求数 (默认: 10)'
    )

    parser.add_argument(
        '-t', '--timeout',
        type=int,
        default=30,
        help='请求超时时间，单位秒 (默认: 30)'
    )

    parser.add_argument(
        '--retries',
        type=int,
        default=2,
        help='失败重试次数 (默认: 2)'
    )

    parser.add_argument(
        '-o', '--output',
        default='reports',
        help='报告输出目录 (默认: reports)'
    )

    parser.add_argument(
        '-H', '--header',
        action='append',
        default=[],
        help='添加自定义请求头，格式: "Header-Name: value"'
    )

    parser.add_argument(
        '--path',
        help='只测试指定的路径 (例如: /users)'
    )

    parser.add_argument(
        '--method',
        help='只测试指定的 HTTP 方法 (例如: GET, POST)'
    )

    parser.add_argument(
        '--max-payloads',
        type=int,
        default=50,
        help='每个参数最大测试 payload 数量 (默认: 50)'
    )

    parser.add_argument(
        '--proxy',
        help='代理服务器地址 (例如: http://127.0.0.1:8080)'
    )

    parser.add_argument(
        '--no-verify-ssl',
        action='store_true',
        default=False,
        help='禁用 SSL 证书验证'
    )

    parser.add_argument(
        '--include-boundary',
        action='store_true',
        default=True,
        help='包含边界值测试 (默认: 启用)'
    )

    parser.add_argument(
        '--include-injection',
        action='store_true',
        default=True,
        help='包含注入测试 (SQL, XSS等) (默认: 启用)'
    )

    parser.add_argument(
        '--include-special',
        action='store_true',
        default=True,
        help='包含特殊字符测试 (默认: 启用)'
    )

    parser.add_argument(
        '--no-progress',
        action='store_true',
        default=False,
        help='禁用进度条'
    )

    parser.add_argument(
        '--dry-run',
        action='store_true',
        default=False,
        help='只生成测试用例，不实际发送请求'
    )

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        default=False,
        help='详细输出模式'
    )

    return parser.parse_args()


def parse_headers(header_list: List[str]) -> Dict[str, str]:
    headers = {}
    for header in header_list:
        if ':' in header:
            key, value = header.split(':', 1)
            headers[key.strip()] = value.strip()
        else:
            print_warning(f"无效的请求头格式: {header}")
    return headers


def validate_file(file_path: str) -> bool:
    if not os.path.exists(file_path):
        print_error(f"文件不存在: {file_path}")
        return False

    valid_extensions = ['.json', '.yaml', '.yml']
    ext = os.path.splitext(file_path)[1].lower()
    if ext not in valid_extensions:
        print_warning(f"文件扩展名 '{ext}' 可能不受支持，将尝试自动检测格式")

    return True


def main():
    args = parse_args()

    print_banner()

    if not validate_file(args.file):
        sys.exit(1)

    config = {
        'file': args.file,
        'url': args.url,
        'concurrency': args.concurrency,
        'rate_limit': args.rate_limit,
        'timeout': args.timeout,
        'retries': args.retries,
        'output_dir': args.output,
        'headers': parse_headers(args.header),
        'path_filter': args.path,
        'method_filter': args.method,
        'max_payloads': args.max_payloads,
        'proxy': args.proxy,
        'verify_ssl': not args.no_verify_ssl,
        'include_boundary': args.include_boundary,
        'include_injection': args.include_injection,
        'include_special': args.include_special,
        'show_progress': not args.no_progress,
        'dry_run': args.dry_run,
        'verbose': args.verbose
    }

    print_info("配置信息:")
    print(f"  目标 URL: {config['url']}")
    print(f"  并发数: {config['concurrency']}")
    print(f"  速率限制: {config['rate_limit']} req/s")
    print(f"  超时时间: {config['timeout']}s")
    print(f"  重试次数: {config['retries']}")
    print()

    print_info("步骤 1/4: 解析 OpenAPI 规范...")
    try:
        parser = OpenAPIParser(args.file)
        endpoints = parser.parse()
        print_success(f"成功解析 {len(endpoints)} 个 API 端点")
    except Exception as e:
        print_error(f"解析 OpenAPI 规范失败: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)

    if args.path:
        endpoints = [e for e in endpoints if args.path in e.path]
        print_info(f"过滤后剩余 {len(endpoints)} 个端点 (路径包含: {args.path})")

    if args.method:
        endpoints = [e for e in endpoints if e.method.upper() == args.method.upper()]
        print_info(f"过滤后剩余 {len(endpoints)} 个端点 (方法: {args.method.upper()})")

    if not endpoints:
        print_warning("没有匹配的端点，退出")
        sys.exit(0)

    print()
    print_info("发现的 API 端点:")
    for ep in endpoints:
        method_color = {
            'GET': Fore.GREEN,
            'POST': Fore.YELLOW,
            'PUT': Fore.BLUE,
            'DELETE': Fore.RED,
            'PATCH': Fore.MAGENTA
        }.get(ep.method.upper(), Fore.WHITE)

        if COLORS_AVAILABLE:
            print(f"  {method_color}{ep.method.upper():7s}{Style.RESET_ALL} {ep.path}")
        else:
            print(f"  {ep.method.upper():7s} {ep.path}")

    print()
    print_info("步骤 2/4: 生成 Fuzzing 测试用例...")
    generator = FuzzPayloadGenerator()
    test_generator = FuzzTestGenerator(generator)

    all_requests = test_generator.generate_requests(
        endpoints=endpoints,
        base_url=config['url'],
        extra_headers=config['headers']
    )

    print_success(f"生成 {len(all_requests)} 个测试用例")

    if args.dry_run:
        print_warning("Dry-run 模式: 不发送实际请求")
        print_info("预览前 5 个测试用例:")
        for i, req in enumerate(all_requests[:5]):
            print(f"\n  [{i+1}] {req.method.upper()} {req.url}")
            if req.params:
                print(f"      参数: {req.params}")
            if req.body:
                print(f"      Body: {str(req.body)[:200]}")
            print(f"      Payload类型: {req.fuzz_payload_type}")
            print(f"      Payload: {str(req.fuzz_payload)[:100]}")
        sys.exit(0)

    print()
    print_info("步骤 3/4: 发送 Fuzzing 请求...")
    sender = RequestSender(
        base_url=config['url'],
        concurrency=config['concurrency'],
        rate_limit=config['rate_limit'],
        timeout=config['timeout'],
        max_retries=config['retries'],
        default_headers=config['headers'],
        verify_ssl=config['verify_ssl'],
        proxy=config['proxy']
    )

    start_time = time.time()
    responses = []

    if TQDM_AVAILABLE and config['show_progress']:
        pbar = tqdm(total=len(all_requests), desc="发送请求", unit="req")

        def progress_callback(completed, total):
            pbar.n = completed
            pbar.refresh()

        responses = sender.send_requests(all_requests, progress_callback)
        pbar.close()
    else:
        responses = sender.send_requests(all_requests)

    elapsed = time.time() - start_time
    sender.close()

    print_success(f"完成！发送 {len(responses)} 个请求，耗时 {elapsed:.2f} 秒")

    print()
    print_info("步骤 4/4: 分析响应...")
    analyzer = ResponseAnalyzer()
    findings = analyzer.analyze_responses(responses)
    summary = analyzer.get_summary()

    print_success(f"分析完成，发现 {len(findings)} 个潜在问题")

    if findings:
        print()
        print_info("发现的问题摘要:")
        print("-" * 60)

        for finding in findings[:20]:
            print_finding(finding)

        if len(findings) > 20:
            print(f"\n... 还有 {len(findings) - 20} 个问题，详见报告")

    print()
    print_info("生成报告...")
    report_gen = ReportGenerator(output_dir=config['output_dir'])
    report_paths = report_gen.generate_reports(summary, findings, config)

    print()
    print_success("报告已生成:")
    print(f"  JSON 报告: {report_paths['json']}")
    print(f"  HTML 报告: {report_paths['html']}")

    print()
    print_info("测试统计:")
    print(f"  总请求数: {summary['total_requests']}")
    print(f"  发现问题: {summary['total_findings']}")
    print(f"  严重: {summary['by_severity'].get('critical', 0)}")
    print(f"  高危: {summary['by_severity'].get('high', 0)}")
    print(f"  中危: {summary['by_severity'].get('medium', 0)}")
    print(f"  低危: {summary['by_severity'].get('low', 0)}")

    if summary['by_severity'].get('critical', 0) > 0 or summary['by_severity'].get('high', 0) > 0:
        print()
        print_warning("⚠️  发现严重安全问题，请及时修复！")
    else:
        print()
        print_success("✅ 未发现严重安全问题")

    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        print_warning("用户中断了测试")
        sys.exit(130)
    except Exception as e:
        print_error(f"发生未预期的错误: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
