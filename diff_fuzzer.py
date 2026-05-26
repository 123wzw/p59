import json
import copy
import hashlib
from typing import Dict, List, Any, Optional, Tuple, Set
from dataclasses import dataclass, field
from enum import Enum


class ChangeType(Enum):
    BREAKING = "breaking"
    NON_BREAKING = "non_breaking"
    INFO = "info"


class DiffSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class FieldDiff:
    path: str
    old_value: Any
    new_value: Any
    change_type: str
    severity: DiffSeverity
    is_breaking: bool
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "old_value": str(self.old_value)[:500] if self.old_value is not None else None,
            "new_value": str(self.new_value)[:500] if self.new_value is not None else None,
            "change_type": self.change_type,
            "severity": self.severity.value,
            "is_breaking": self.is_breaking,
            "description": self.description
        }


@dataclass
class ResponseComparison:
    request_id: str
    method: str
    path: str
    payload: Any
    old_status_code: int
    new_status_code: int
    old_response_time: float
    new_response_time: float
    old_body: Any = None
    new_body: Any = None
    old_headers: Dict[str, str] = field(default_factory=dict)
    new_headers: Dict[str, str] = field(default_factory=dict)
    field_diffs: List[FieldDiff] = field(default_factory=list)
    has_breaking_changes: bool = False
    has_any_changes: bool = False
    breaking_count: int = 0
    non_breaking_count: int = 0
    similarity_score: float = 1.0
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "method": self.method,
            "path": self.path,
            "payload": str(self.payload)[:500] if self.payload is not None else None,
            "old_status_code": self.old_status_code,
            "new_status_code": self.new_status_code,
            "old_response_time": self.old_response_time,
            "new_response_time": self.new_response_time,
            "old_body_preview": str(self.old_body)[:300] if self.old_body else None,
            "new_body_preview": str(self.new_body)[:300] if self.new_body else None,
            "field_diffs": [d.to_dict() for d in self.field_diffs],
            "has_breaking_changes": self.has_breaking_changes,
            "has_any_changes": self.has_any_changes,
            "breaking_count": self.breaking_count,
            "non_breaking_count": self.non_breaking_count,
            "similarity_score": self.similarity_score,
            "summary": self.summary
        }


class SchemaComparator:
    @staticmethod
    def get_type(value: Any) -> str:
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, int):
            return "integer"
        if isinstance(value, float):
            return "number"
        if isinstance(value, str):
            return "string"
        if isinstance(value, list):
            return "array"
        if isinstance(value, dict):
            return "object"
        return type(value).__name__

    @staticmethod
    def is_compatible_type(old_val: Any, new_val: Any) -> bool:
        if old_val is None or new_val is None:
            return True

        old_type = SchemaComparator.get_type(old_val)
        new_type = SchemaComparator.get_type(new_val)

        compatible_pairs = {
            ("integer", "number"),
            ("integer", "string"),
            ("boolean", "string"),
            ("number", "string"),
        }

        if old_type == new_type:
            return True
        if (old_type, new_type) in compatible_pairs:
            return True

        return False

    @staticmethod
    def flatten_object(
        obj: Any,
        prefix: str = "",
        max_depth: int = 10,
        current_depth: int = 0
    ) -> Dict[str, Any]:
        result = {}
        if current_depth >= max_depth:
            return {prefix: obj}

        if isinstance(obj, dict):
            for key, value in obj.items():
                new_prefix = f"{prefix}.{key}" if prefix else key
                result.update(SchemaComparator.flatten_object(
                    value, new_prefix, max_depth, current_depth + 1
                ))
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                new_prefix = f"{prefix}[{i}]"
                result.update(SchemaComparator.flatten_object(
                    item, new_prefix, max_depth, current_depth + 1
                ))
        else:
            result[prefix] = obj

        return result


class ResponseDiffer:
    def __init__(
        self,
        ignore_fields: Optional[Set[str]] = None,
        ignore_value_changes: bool = False,
        tolerance: float = 0.01
    ):
        self.ignore_fields = ignore_fields or set()
        self.ignore_value_changes = ignore_value_changes
        self.tolerance = tolerance
        self.comparisons: List[ResponseComparison] = []

    def compare_responses(
        self,
        method: str,
        path: str,
        payload: Any,
        old_response,
        new_response
    ) -> ResponseComparison:
        request_id = hashlib.md5(
            f"{method}{path}{str(payload)}".encode()
        ).hexdigest()[:16]

        old_body = self._parse_body(old_response.response_body)
        new_body = self._parse_body(new_response.response_body)

        field_diffs = self._diff_bodies(old_body, new_body)

        status_diff = self._check_status_change(
            old_response.status_code,
            new_response.status_code
        )
        if status_diff:
            field_diffs.insert(0, status_diff)

        header_diffs = self._diff_headers(
            old_response.response_headers,
            new_response.response_headers
        )
        field_diffs.extend(header_diffs)

        time_diff = self._check_performance_change(
            old_response.response_time,
            new_response.response_time
        )
        if time_diff:
            field_diffs.append(time_diff)

        breaking_count = sum(1 for d in field_diffs if d.is_breaking)
        non_breaking_count = sum(1 for d in field_diffs if not d.is_breaking)

        similarity = self._calculate_similarity(old_body, new_body, field_diffs)

        has_breaking = breaking_count > 0
        has_changes = len(field_diffs) > 0

        summary = self._generate_summary(
            method, path, field_diffs, similarity, has_breaking
        )

        comparison = ResponseComparison(
            request_id=request_id,
            method=method,
            path=path,
            payload=payload,
            old_status_code=old_response.status_code,
            new_status_code=new_response.status_code,
            old_response_time=old_response.response_time,
            new_response_time=new_response.response_time,
            old_body=old_body,
            new_body=new_body,
            old_headers=old_response.response_headers,
            new_headers=new_response.response_headers,
            field_diffs=field_diffs,
            has_breaking_changes=has_breaking,
            has_any_changes=has_changes,
            breaking_count=breaking_count,
            non_breaking_count=non_breaking_count,
            similarity_score=similarity,
            summary=summary
        )

        self.comparisons.append(comparison)
        return comparison

    def _parse_body(self, body_str: str) -> Any:
        if not body_str or not body_str.strip():
            return None
        try:
            return json.loads(body_str)
        except (json.JSONDecodeError, TypeError):
            return body_str

    def _diff_bodies(
        self,
        old_body: Any,
        new_body: Any
    ) -> List[FieldDiff]:
        diffs: List[FieldDiff] = []

        if old_body is None and new_body is None:
            return diffs

        if old_body is None and new_body is not None:
            diffs.append(FieldDiff(
                path="root",
                old_value=None,
                new_value="response body added",
                change_type="body_added",
                severity=DiffSeverity.HIGH,
                is_breaking=True,
                description="响应体从空变为非空，可能是破坏性变更"
            ))
            return diffs

        if old_body is not None and new_body is None:
            diffs.append(FieldDiff(
                path="root",
                old_value="response body existed",
                new_value=None,
                change_type="body_removed",
                severity=DiffSeverity.CRITICAL,
                is_breaking=True,
                description="响应体从非空变为空，这是破坏性变更"
            ))
            return diffs

        old_type = SchemaComparator.get_type(old_body)
        new_type = SchemaComparator.get_type(new_body)

        if old_type != new_type:
            if not SchemaComparator.is_compatible_type(old_body, new_body):
                diffs.append(FieldDiff(
                    path="root",
                    old_value=old_body,
                    new_value=new_body,
                    change_type="type_change",
                    severity=DiffSeverity.CRITICAL,
                    is_breaking=True,
                    description=f"响应体类型从 {old_type} 变为 {new_type}"
                ))
                return diffs

        if isinstance(old_body, dict) and isinstance(new_body, dict):
            diffs.extend(self._diff_objects(old_body, new_body))
        elif isinstance(old_body, list) and isinstance(new_body, list):
            diffs.extend(self._diff_arrays(old_body, new_body))
        else:
            if not self.ignore_value_changes:
                if not self._values_equal(old_body, new_body):
                    diffs.append(FieldDiff(
                        path="root",
                        old_value=old_body,
                        new_value=new_body,
                        change_type="value_change",
                        severity=DiffSeverity.LOW,
                        is_breaking=False,
                        description="响应体值发生变化"
                    ))

        return diffs

    def _diff_objects(
        self,
        old_obj: Dict[str, Any],
        new_obj: Dict[str, Any],
        prefix: str = ""
    ) -> List[FieldDiff]:
        diffs: List[FieldDiff] = []

        old_keys = set(old_obj.keys())
        new_keys = set(new_obj.keys())

        added_keys = new_keys - old_keys - self.ignore_fields
        removed_keys = old_keys - new_keys - self.ignore_fields
        common_keys = old_keys & new_keys - self.ignore_fields

        for key in added_keys:
            full_path = f"{prefix}.{key}" if prefix else key
            diffs.append(FieldDiff(
                path=full_path,
                old_value=None,
                new_value=new_obj[key],
                change_type="field_added",
                severity=DiffSeverity.LOW,
                is_breaking=False,
                description=f"新增字段: {full_path}"
            ))

        for key in removed_keys:
            full_path = f"{prefix}.{key}" if prefix else key
            diffs.append(FieldDiff(
                path=full_path,
                old_value=old_obj[key],
                new_value=None,
                change_type="field_removed",
                severity=DiffSeverity.HIGH,
                is_breaking=True,
                description=f"删除字段: {full_path} - 这是破坏性变更"
            ))

        for key in common_keys:
            full_path = f"{prefix}.{key}" if prefix else key
            old_val = old_obj[key]
            new_val = new_obj[key]

            old_type = SchemaComparator.get_type(old_val)
            new_type = SchemaComparator.get_type(new_val)

            if old_type != new_type:
                if not SchemaComparator.is_compatible_type(old_val, new_val):
                    diffs.append(FieldDiff(
                        path=full_path,
                        old_value=old_val,
                        new_value=new_val,
                        change_type="type_change",
                        severity=DiffSeverity.HIGH,
                        is_breaking=True,
                        description=f"字段 {full_path} 类型从 {old_type} 变为 {new_type}"
                    ))
                    continue

            if isinstance(old_val, dict) and isinstance(new_val, dict):
                diffs.extend(self._diff_objects(old_val, new_val, full_path))
            elif isinstance(old_val, list) and isinstance(new_val, list):
                diffs.extend(self._diff_arrays(old_val, new_val, full_path))
            elif not self.ignore_value_changes:
                if not self._values_equal(old_val, new_val):
                    diffs.append(FieldDiff(
                        path=full_path,
                        old_value=old_val,
                        new_value=new_val,
                        change_type="value_change",
                        severity=DiffSeverity.LOW,
                        is_breaking=False,
                        description=f"字段 {full_path} 值发生变化"
                    ))

        return diffs

    def _diff_arrays(
        self,
        old_arr: List[Any],
        new_arr: List[Any],
        prefix: str = ""
    ) -> List[FieldDiff]:
        diffs: List[FieldDiff] = []

        old_len = len(old_arr)
        new_len = len(new_arr)

        if old_len != new_len:
            diffs.append(FieldDiff(
                path=prefix or "root",
                old_value=old_len,
                new_value=new_len,
                change_type="array_length_change",
                severity=DiffSeverity.MEDIUM,
                is_breaking=False,
                description=f"数组长度从 {old_len} 变为 {new_len}"
            ))

        for i in range(min(old_len, new_len)):
            item_path = f"{prefix}[{i}]"
            old_item = old_arr[i]
            new_item = new_arr[i]

            if isinstance(old_item, dict) and isinstance(new_item, dict):
                diffs.extend(self._diff_objects(old_item, new_item, item_path))
            elif isinstance(old_item, list) and isinstance(new_item, list):
                diffs.extend(self._diff_arrays(old_item, new_item, item_path))
            elif not self._values_equal(old_item, new_item):
                if not self.ignore_value_changes:
                    diffs.append(FieldDiff(
                        path=item_path,
                        old_value=old_item,
                        new_value=new_item,
                        change_type="value_change",
                        severity=DiffSeverity.LOW,
                        is_breaking=False,
                        description=f"数组元素 {item_path} 值变化"
                    ))

        return diffs

    def _diff_headers(
        self,
        old_headers: Dict[str, str],
        new_headers: Dict[str, str]
    ) -> List[FieldDiff]:
        diffs: List[FieldDiff] = []

        old_lower = {k.lower(): v for k, v in old_headers.items()}
        new_lower = {k.lower(): v for k, v in new_headers.items()}

        structural_headers = {
            'content-type', 'content-encoding', 'transfer-encoding',
            'content-length', 'accept-ranges'
        }

        for header_name in structural_headers:
            old_val = old_lower.get(header_name)
            new_val = new_lower.get(header_name)

            if old_val != new_val:
                diffs.append(FieldDiff(
                    path=f"header.{header_name}",
                    old_value=old_val,
                    new_value=new_val,
                    change_type="header_change",
                    severity=DiffSeverity.MEDIUM,
                    is_breaking=False,
                    description=f"响应头 {header_name} 变化: {old_val} → {new_val}"
                ))

        return diffs

    def _check_status_change(
        self,
        old_code: int,
        new_code: int
    ) -> Optional[FieldDiff]:
        if old_code == new_code:
            return None

        old_category = old_code // 100
        new_category = new_code // 100

        if old_category != new_category:
            severity = DiffSeverity.CRITICAL
            is_breaking = True
            desc = f"状态码类别发生变化: {old_code} → {new_code}"
        elif old_code != new_code:
            severity = DiffSeverity.MEDIUM
            is_breaking = False
            desc = f"状态码变化: {old_code} → {new_code}"
        else:
            return None

        return FieldDiff(
            path="status_code",
            old_value=old_code,
            new_value=new_code,
            change_type="status_code_change",
            severity=severity,
            is_breaking=is_breaking,
            description=desc
        )

    def _check_performance_change(
        self,
        old_time: float,
        new_time: float
    ) -> Optional[FieldDiff]:
        if old_time == 0:
            return None

        change_pct = abs(new_time - old_time) / old_time * 100

        if change_pct > 200:
            return FieldDiff(
                path="response_time",
                old_value=f"{old_time:.2f}ms",
                new_value=f"{new_time:.2f}ms",
                change_type="performance_regression",
                severity=DiffSeverity.MEDIUM,
                is_breaking=False,
                description=f"性能退化: 响应时间增加 {change_pct:.1f}%"
            )

        return None

    def _values_equal(self, old_val: Any, new_val: Any) -> bool:
        if old_val == new_val:
            return True

        if isinstance(old_val, float) and isinstance(new_val, float):
            return abs(old_val - new_val) <= self.tolerance

        return False

    def _calculate_similarity(
        self,
        old_body: Any,
        new_body: Any,
        diffs: List[FieldDiff]
    ) -> float:
        if old_body is None and new_body is None:
            return 1.0

        if old_body is None or new_body is None:
            return 0.0

        old_flat = SchemaComparator.flatten_object(old_body)
        new_flat = SchemaComparator.flatten_object(new_body)

        old_keys = set(old_flat.keys())
        new_keys = set(new_flat.keys())

        all_keys = old_keys | new_keys
        if not all_keys:
            return 1.0

        matching_keys = old_keys & new_keys
        matching_values = sum(
            1 for k in matching_keys
            if self._values_equal(old_flat.get(k), new_flat.get(k))
        )

        score = (matching_values + len(matching_keys - matching_keys)) / len(all_keys)
        return max(0.0, min(1.0, score))

    def _generate_summary(
        self,
        method: str,
        path: str,
        diffs: List[FieldDiff],
        similarity: float,
        has_breaking: bool
    ) -> str:
        if not diffs:
            return f"✅ {method} {path} - 无差异"

        breaking = [d for d in diffs if d.is_breaking]
        non_breaking = [d for d in diffs if not d.is_breaking]

        parts = []
        if breaking:
            parts.append(f"❌ {len(breaking)} 个破坏性变更")
        if non_breaking:
            parts.append(f"⚠️ {len(non_breaking)} 个非破坏性变更")

        return f"{'🔴' if has_breaking else '🟡'} {method} {path} - {', '.join(parts)} (相似度: {similarity:.1%})"

    def get_statistics(self) -> Dict[str, Any]:
        total = len(self.comparisons)
        with_changes = sum(1 for c in self.comparisons if c.has_any_changes)
        with_breaking = sum(1 for c in self.comparisons if c.has_breaking_changes)

        total_breaking = sum(c.breaking_count for c in self.comparisons)
        total_non_breaking = sum(c.non_breaking_count for c in self.comparisons)

        avg_similarity = (
            sum(c.similarity_score for c in self.comparisons) / total
            if total > 0 else 0
        )

        by_change_type: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}

        for comp in self.comparisons:
            for diff in comp.field_diffs:
                by_change_type[diff.change_type] = by_change_type.get(diff.change_type, 0) + 1
                by_severity[diff.severity.value] = by_severity.get(diff.severity.value, 0) + 1

        breaking_endpoints = [
            {"method": c.method, "path": c.path, "breaking_count": c.breaking_count}
            for c in self.comparisons if c.has_breaking_changes
        ]

        return {
            "total_requests": total,
            "with_changes": with_changes,
            "with_breaking_changes": with_breaking,
            "no_changes": total - with_changes,
            "total_breaking_diffs": total_breaking,
            "total_non_breaking_diffs": total_non_breaking,
            "average_similarity": avg_similarity,
            "by_change_type": by_change_type,
            "by_severity": by_severity,
            "breaking_endpoints": breaking_endpoints
        }
