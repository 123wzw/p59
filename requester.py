import time
import threading
import requests
from typing import Dict, List, Any, Optional, Callable
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed
from queue import Queue
from urllib.parse import urljoin


@dataclass
class FuzzRequest:
    url: str
    method: str
    params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    body: Any = None
    content_type: str = 'application/json'
    timeout: int = 30
    fuzz_payload: Any = None
    fuzz_payload_type: str = ''
    fuzz_category: str = ''
    parameter_name: str = ''
    endpoint_path: str = ''
    endpoint_method: str = ''


@dataclass
class FuzzResponse:
    request: FuzzRequest
    status_code: int
    response_time: float
    response_body: str
    response_headers: Dict[str, str]
    error: Optional[str] = None
    error_stack: Optional[str] = None
    is_timeout: bool = False
    is_connection_error: bool = False


class RateLimiter:
    def __init__(self, rate_per_second: float = 10.0):
        self.rate = rate_per_second
        self.min_interval = 1.0 / rate_per_second
        self.last_request_time = 0.0
        self.lock = threading.Lock()

    def acquire(self):
        with self.lock:
            now = time.time()
            elapsed = now - self.last_request_time
            if elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self.last_request_time = time.time()


class RequestSender:
    def __init__(
        self,
        base_url: str = '',
        concurrency: int = 10,
        rate_limit: float = 10.0,
        timeout: int = 30,
        max_retries: int = 2,
        retry_delay: float = 1.0,
        default_headers: Optional[Dict[str, str]] = None,
        verify_ssl: bool = False,
        proxy: Optional[str] = None
    ):
        self.base_url = base_url.rstrip('/') if base_url else ''
        self.concurrency = concurrency
        self.rate_limiter = RateLimiter(rate_limit)
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self.default_headers = default_headers or {
            'User-Agent': 'APIFuzzer/1.0',
            'Accept': 'application/json, text/plain, */*'
        }
        self.verify_ssl = verify_ssl
        self.proxy = proxy
        self.session = requests.Session()
        if not verify_ssl:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _build_url(self, path: str) -> str:
        if self.base_url:
            return urljoin(self.base_url + '/', path.lstrip('/'))
        return path

    def _send_single_request(self, fuzz_request: FuzzRequest) -> FuzzResponse:
        url = self._build_url(fuzz_request.url)

        for attempt in range(self.max_retries + 1):
            try:
                self.rate_limiter.acquire()

                headers = {**self.default_headers, **fuzz_request.headers}

                kwargs = {
                    'method': fuzz_request.method.upper(),
                    'url': url,
                    'headers': headers,
                    'timeout': fuzz_request.timeout,
                    'verify': self.verify_ssl,
                    'allow_redirects': True
                }

                if self.proxy:
                    kwargs['proxies'] = {
                        'http': self.proxy,
                        'https': self.proxy
                    }

                if fuzz_request.params:
                    kwargs['params'] = fuzz_request.params

                if fuzz_request.body is not None:
                    if fuzz_request.content_type == 'application/json':
                        kwargs['json'] = fuzz_request.body
                    elif fuzz_request.content_type == 'application/x-www-form-urlencoded':
                        kwargs['data'] = fuzz_request.body
                    else:
                        kwargs['data'] = str(fuzz_request.body)
                        headers['Content-Type'] = fuzz_request.content_type

                start_time = time.time()
                response = self.session.request(**kwargs)
                response_time = (time.time() - start_time) * 1000

                return FuzzResponse(
                    request=fuzz_request,
                    status_code=response.status_code,
                    response_time=response_time,
                    response_body=response.text[:10000],
                    response_headers=dict(response.headers),
                    error=None,
                    error_stack=None
                )

            except requests.exceptions.Timeout:
                if attempt < self.max_retries:
                    time.sleep(self.retry_delay)
                    continue
                return FuzzResponse(
                    request=fuzz_request,
                    status_code=0,
                    response_time=self.timeout * 1000,
                    response_body='',
                    response_headers={},
                    error='Request timeout',
                    is_timeout=True
                )

            except requests.exceptions.ConnectionError as e:
                if attempt < self.max_retries:
                    time.sleep(self.retry_delay)
                    continue
                return FuzzResponse(
                    request=fuzz_request,
                    status_code=0,
                    response_time=0,
                    response_body='',
                    response_headers={},
                    error=f'Connection error: {str(e)}',
                    is_connection_error=True
                )

            except Exception as e:
                import traceback
                if attempt < self.max_retries:
                    time.sleep(self.retry_delay)
                    continue
                return FuzzResponse(
                    request=fuzz_request,
                    status_code=0,
                    response_time=0,
                    response_body='',
                    response_headers={},
                    error=str(e),
                    error_stack=traceback.format_exc()
                )

        return FuzzResponse(
            request=fuzz_request,
            status_code=0,
            response_time=0,
            response_body='',
            response_headers={},
            error='Max retries exceeded'
        )

    def send_requests(
        self,
        requests_list: List[FuzzRequest],
        progress_callback: Optional[Callable[[int, int], None]] = None
    ) -> List[FuzzResponse]:
        responses = []
        total = len(requests_list)

        with ThreadPoolExecutor(max_workers=self.concurrency) as executor:
            future_to_request = {
                executor.submit(self._send_single_request, req): req
                for req in requests_list
            }

            completed = 0
            for future in as_completed(future_to_request):
                try:
                    response = future.result()
                    responses.append(response)
                except Exception as e:
                    req = future_to_request[future]
                    responses.append(FuzzResponse(
                        request=req,
                        status_code=0,
                        response_time=0,
                        response_body='',
                        response_headers={},
                        error=str(e)
                    ))

                completed += 1
                if progress_callback:
                    progress_callback(completed, total)

        return responses

    def close(self):
        self.session.close()


class FuzzTestGenerator:
    def __init__(self, generator):
        self.generator = generator

    def generate_requests(
        self,
        endpoints: List,
        base_url: str = '',
        extra_headers: Optional[Dict[str, str]] = None
    ) -> List[FuzzRequest]:
        all_requests = []

        for endpoint in endpoints:
            requests = self._generate_for_endpoint(endpoint, base_url, extra_headers)
            all_requests.extend(requests)

        return all_requests

    def _generate_for_endpoint(
        self,
        endpoint,
        base_url: str = '',
        extra_headers: Optional[Dict[str, str]] = None
    ) -> List[FuzzRequest]:
        requests = []

        path_params = [p for p in endpoint.parameters if p.in_location == 'path']
        query_params = [p for p in endpoint.parameters if p.in_location == 'query']
        header_params = [p for p in endpoint.parameters if p.in_location == 'header']
        cookie_params = [p for p in endpoint.parameters if p.in_location == 'cookie']

        base_path = self._build_path(endpoint.path, path_params)

        for param in query_params:
            payloads = self.generator.generate_payloads_for_parameter(
                param_type=param.type,
                param_format=param.format,
                max_length=param.max_length,
                required=param.required
            )

            for fuzz_payload in payloads:
                params = {p.name: self._get_default_value(p) for p in query_params if p.name != param.name}
                params[param.name] = fuzz_payload.value

                headers = {}
                if extra_headers:
                    headers.update(extra_headers)
                for h in header_params:
                    headers[h.name] = self._get_default_value(h)

                requests.append(FuzzRequest(
                    url=base_url + base_path if base_url else base_path,
                    method=endpoint.method,
                    params=params,
                    headers=headers,
                    body=None,
                    fuzz_payload=fuzz_payload.value,
                    fuzz_payload_type=fuzz_payload.payload_type,
                    fuzz_category=fuzz_payload.category,
                    parameter_name=param.name,
                    endpoint_path=endpoint.path,
                    endpoint_method=endpoint.method
                ))

        if not query_params and not path_params:
            params = {}
            headers = {}
            if extra_headers:
                headers.update(extra_headers)

            requests.append(FuzzRequest(
                url=base_url + base_path if base_url else base_path,
                method=endpoint.method,
                params=params,
                headers=headers,
                body=None,
                fuzz_payload=None,
                fuzz_payload_type='no_params',
                fuzz_category='normal',
                parameter_name='',
                endpoint_path=endpoint.path,
                endpoint_method=endpoint.method
            ))

        if endpoint.request_body:
            schema_to_use = endpoint.request_body.resolved_schema or endpoint.request_body.schema
            if schema_to_use:
                body_payloads = self.generator.generate_request_body_payloads(
                    schema_to_use
                )

                for body_payload in body_payloads:
                    headers = {'Content-Type': endpoint.request_body.content_type}
                    if extra_headers:
                        headers.update(extra_headers)

                    requests.append(FuzzRequest(
                        url=base_url + base_path if base_url else base_path,
                        method=endpoint.method,
                        params={},
                        headers=headers,
                        body=body_payload,
                        content_type=endpoint.request_body.content_type,
                        fuzz_payload=body_payload,
                        fuzz_payload_type='body_fuzz',
                        fuzz_category='body',
                        parameter_name='request_body',
                        endpoint_path=endpoint.path,
                        endpoint_method=endpoint.method
                    ))

        return requests

    def _build_path(self, path: str, path_params: List) -> str:
        result = path
        for param in path_params:
            placeholder = '{' + param.name + '}'
            if placeholder in result:
                result = result.replace(placeholder, str(self._get_default_value(param)))
        return result

    def _get_default_value(self, param) -> Any:
        if param.default is not None:
            return param.default
        if param.enum:
            return param.enum[0]
        if param.type == 'integer':
            return 1
        if param.type == 'number':
            return 1.0
        if param.type == 'boolean':
            return True
        if param.type == 'array':
            return []
        if param.format == 'date':
            return '2023-01-01'
        if param.format == 'date-time':
            return '2023-01-01T00:00:00Z'
        if param.format == 'email':
            return 'test@example.com'
        if param.format == 'uuid':
            return '550e8400-e29b-41d4-a716-446655440000'
        return 'test'
