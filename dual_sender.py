import time
import threading
import requests
from typing import Dict, List, Any, Optional, Callable
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed

from requester import FuzzRequest, FuzzResponse, RequestSender


@dataclass
class DualResponse:
    fuzz_request: FuzzRequest
    old_response: Optional[FuzzResponse] = None
    new_response: Optional[FuzzResponse] = None
    has_error: bool = False
    error_message: str = ""


class DualEnvironmentSender:
    def __init__(
        self,
        concurrency: int = 10,
        rate_limit: float = 10.0,
        timeout: int = 30,
        max_retries: int = 2,
        default_headers: Optional[Dict[str, str]] = None,
        verify_ssl: bool = False,
        proxy: Optional[str] = None
    ):
        self.concurrency = concurrency
        self.timeout = timeout
        self.max_retries = max_retries
        self.default_headers = default_headers or {}
        self.verify_ssl = verify_ssl
        self.proxy = proxy

        self.old_sender = RequestSender(
            concurrency=1,
            rate_limit=rate_limit,
            timeout=timeout,
            max_retries=max_retries,
            default_headers=default_headers,
            verify_ssl=verify_ssl,
            proxy=proxy
        )
        self.new_sender = RequestSender(
            concurrency=1,
            rate_limit=rate_limit,
            timeout=timeout,
            max_retries=max_retries,
            default_headers=default_headers,
            verify_ssl=verify_ssl,
            proxy=proxy
        )

    def send_dual_requests(
        self,
        requests_list: List[FuzzRequest],
        old_base_url: str,
        new_base_url: str,
        progress_callback: Optional[Callable[[int, int], None]] = None
    ) -> List[DualResponse]:
        responses = []
        total = len(requests_list)

        with ThreadPoolExecutor(max_workers=self.concurrency) as executor:
            future_to_req = {
                executor.submit(
                    self._send_single_dual,
                    req,
                    old_base_url,
                    new_base_url
                ): req
                for req in requests_list
            }

            completed = 0
            for future in as_completed(future_to_req):
                try:
                    result = future.result()
                    responses.append(result)
                except Exception as e:
                    req = future_to_req[future]
                    responses.append(DualResponse(
                        fuzz_request=req,
                        has_error=True,
                        error_message=str(e)
                    ))

                completed += 1
                if progress_callback:
                    progress_callback(completed, total)

        return responses

    def _send_single_dual(
        self,
        fuzz_request: FuzzRequest,
        old_base_url: str,
        new_base_url: str
    ) -> DualResponse:
        old_request = self._build_request(fuzz_request, old_base_url)
        new_request = self._build_request(fuzz_request, new_base_url)

        old_response = self.old_sender._send_single_request(old_request)
        new_response = self.new_sender._send_single_request(new_request)

        return DualResponse(
            fuzz_request=fuzz_request,
            old_response=old_response,
            new_response=new_response
        )

    def _build_request(
        self,
        original: FuzzRequest,
        base_url: str
    ) -> FuzzRequest:
        import copy
        from urllib.parse import urljoin

        new_url = urljoin(base_url.rstrip('/') + '/', original.url.lstrip('/'))

        return FuzzRequest(
            url=new_url,
            method=original.method,
            params=copy.deepcopy(original.params),
            headers=copy.deepcopy(original.headers),
            body=copy.deepcopy(original.body),
            content_type=original.content_type,
            timeout=original.timeout,
            fuzz_payload=original.fuzz_payload,
            fuzz_payload_type=original.fuzz_payload_type,
            fuzz_category=original.fuzz_category,
            parameter_name=original.parameter_name,
            endpoint_path=original.endpoint_path,
            endpoint_method=original.endpoint_method
        )

    def close(self):
        self.old_sender.close()
        self.new_sender.close()
