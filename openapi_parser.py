import json
import yaml
import os
import copy
from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass, field


@dataclass
class Parameter:
    name: str
    in_location: str
    type: str
    required: bool = False
    default: Any = None
    enum: List[Any] = field(default_factory=list)
    format: Optional[str] = None
    pattern: Optional[str] = None
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    schema: Dict[str, Any] = field(default_factory=dict)
    description: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Parameter':
        return cls(
            name=data.get('name', ''),
            in_location=data.get('in', 'query'),
            type=data.get('type', 'string'),
            required=data.get('required', False),
            default=data.get('default'),
            enum=data.get('enum', []),
            format=data.get('format'),
            pattern=data.get('pattern'),
            minimum=data.get('minimum'),
            maximum=data.get('maximum'),
            min_length=data.get('minLength'),
            max_length=data.get('maxLength'),
            schema=data.get('schema', {}),
            description=data.get('description')
        )


@dataclass
class RequestBody:
    content_type: str
    schema: Dict[str, Any] = field(default_factory=dict)
    resolved_schema: Dict[str, Any] = field(default_factory=dict)
    required: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any], resolver: 'SchemaResolver') -> 'RequestBody':
        content = data.get('content', {})
        content_type = list(content.keys())[0] if content else 'application/json'
        raw_schema = list(content.values())[0].get('schema', {}) if content else {}
        resolved_schema = resolver.resolve_schema(raw_schema) if resolver else raw_schema
        return cls(
            content_type=content_type,
            schema=raw_schema,
            resolved_schema=resolved_schema,
            required=data.get('required', False)
        )


@dataclass
class Endpoint:
    path: str
    method: str
    summary: str = ''
    description: str = ''
    parameters: List[Parameter] = field(default_factory=list)
    request_body: Optional[RequestBody] = None
    responses: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    operation_id: str = ''
    security: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def full_name(self) -> str:
        return f"{self.method.upper()} {self.path}"


class SchemaResolver:
    def __init__(self, spec: Dict[str, Any]):
        self.spec = spec
        self._resolving_refs: Set[str] = set()

    def resolve_ref(self, ref: str) -> Dict[str, Any]:
        if not ref.startswith('#/'):
            return {}

        parts = ref[2:].split('/')
        current = self.spec

        for part in parts:
            part = part.replace('~1', '/').replace('~0', '~')
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return {}

        if isinstance(current, dict):
            return self.resolve_schema(current)
        return {}

    def resolve_schema(self, schema: Dict[str, Any], depth: int = 0) -> Dict[str, Any]:
        if depth > 10:
            return schema

        if not isinstance(schema, dict):
            return schema

        if '$ref' in schema:
            ref = schema['$ref']
            if ref in self._resolving_refs:
                return {}
            self._resolving_refs.add(ref)
            try:
                resolved = self.resolve_ref(ref)
            finally:
                self._resolving_refs.discard(ref)
            return resolved

        if 'allOf' in schema:
            return self._resolve_all_of(schema, depth)

        if 'oneOf' in schema:
            return self._resolve_one_of(schema, depth)

        if 'anyOf' in schema:
            return self._resolve_any_of(schema, depth)

        result = copy.deepcopy(schema)

        if 'properties' in result:
            resolved_properties = {}
            for prop_name, prop_schema in result['properties'].items():
                resolved_properties[prop_name] = self.resolve_schema(prop_schema, depth + 1)
            result['properties'] = resolved_properties

        if 'items' in result:
            result['items'] = self.resolve_schema(result['items'], depth + 1)

        if 'additionalProperties' in result and isinstance(result['additionalProperties'], dict):
            result['additionalProperties'] = self.resolve_schema(result['additionalProperties'], depth + 1)

        return result

    def _resolve_all_of(self, schema: Dict[str, Any], depth: int) -> Dict[str, Any]:
        all_of = schema.get('allOf', [])
        result = {}
        required_fields: Set[str] = set()

        for sub_schema in all_of:
            resolved = self.resolve_schema(sub_schema, depth + 1)
            if not resolved:
                continue

            if 'properties' in resolved:
                if 'properties' not in result:
                    result['properties'] = {}
                result['properties'].update(resolved['properties'])

            if 'required' in resolved:
                required_fields.update(resolved['required'])

            for key in ['type', 'title', 'description', 'format', 'example', 'default']:
                if key in resolved and key not in result:
                    result[key] = resolved[key]

            for key in ['minimum', 'maximum', 'minLength', 'maxLength', 'minItems', 'maxItems', 'enum', 'pattern']:
                if key in resolved:
                    result[key] = resolved[key]

            if 'items' in resolved:
                result['items'] = resolved['items']

            if 'additionalProperties' in resolved:
                result['additionalProperties'] = resolved['additionalProperties']

        for key, value in schema.items():
            if key != 'allOf':
                result[key] = value

        if 'properties' not in result:
            result['properties'] = {}

        if required_fields:
            result['required'] = list(required_fields) + schema.get('required', [])

        if 'type' not in result and 'properties' in result:
            result['type'] = 'object'

        return result

    def _resolve_one_of(self, schema: Dict[str, Any], depth: int) -> Dict[str, Any]:
        one_of = schema.get('oneOf', [])
        if not one_of:
            return schema

        resolved_schemas = []
        for sub_schema in one_of:
            resolved = self.resolve_schema(sub_schema, depth + 1)
            if resolved:
                resolved_schemas.append(resolved)

        if not resolved_schemas:
            return schema

        merged_properties = {}
        merged_required: Set[str] = set()

        for s in resolved_schemas:
            if 'properties' in s:
                merged_properties.update(s['properties'])
            if 'required' in s:
                merged_required.update(s['required'])

        result = {
            'type': 'object',
            'properties': merged_properties,
            'required': list(merged_required),
            '_oneOf_schemas': resolved_schemas
        }

        for key in ['title', 'description']:
            if key in schema:
                result[key] = schema[key]

        return result

    def _resolve_any_of(self, schema: Dict[str, Any], depth: int) -> Dict[str, Any]:
        any_of = schema.get('anyOf', [])
        if not any_of:
            return schema

        resolved_schemas = []
        for sub_schema in any_of:
            resolved = self.resolve_schema(sub_schema, depth + 1)
            if resolved:
                resolved_schemas.append(resolved)

        if not resolved_schemas:
            return schema

        merged_properties = {}
        merged_required: Set[str] = set()

        for s in resolved_schemas:
            if 'properties' in s:
                merged_properties.update(s['properties'])
            if 'required' in s:
                merged_required.update(s['required'])

        result = {
            'type': 'object',
            'properties': merged_properties,
            'required': list(merged_required),
            '_anyOf_schemas': resolved_schemas
        }

        for key in ['title', 'description']:
            if key in schema:
                result[key] = schema[key]

        return result

    def resolve_parameter_schema(self, param: Dict[str, Any]) -> Dict[str, Any]:
        if 'schema' in param:
            return self.resolve_schema(param['schema'])
        return self.resolve_schema(param)


class OpenAPIParser:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.spec: Dict[str, Any] = {}
        self.endpoints: List[Endpoint] = []
        self.servers: List[str] = []
        self.base_path: str = ''
        self.resolver: Optional[SchemaResolver] = None

    def parse(self) -> List[Endpoint]:
        self._load_file()
        self.resolver = SchemaResolver(self.spec)
        self._extract_servers()
        self._extract_base_path()
        self._extract_endpoints()
        return self.endpoints

    def _load_file(self):
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"File not found: {self.file_path}")

        _, ext = os.path.splitext(self.file_path)

        with open(self.file_path, 'r', encoding='utf-8') as f:
            if ext.lower() in ('.yaml', '.yml'):
                self.spec = yaml.safe_load(f)
            elif ext.lower() in ('.json', ):
                self.spec = json.load(f)
            else:
                content = f.read()
                try:
                    self.spec = json.loads(content)
                except json.JSONDecodeError:
                    try:
                        self.spec = yaml.safe_load(content)
                    except yaml.YAMLError:
                        raise ValueError(f"Unsupported file format: {ext}")

        if not self.spec:
            raise ValueError("Empty or invalid OpenAPI specification")

    def _extract_servers(self):
        servers = self.spec.get('servers', [])
        for server in servers:
            url = server.get('url', '')
            if url:
                self.servers.append(url)

    def _extract_base_path(self):
        self.base_path = self.spec.get('basePath', '') or ''

    def _resolve_parameter(self, param: Dict[str, Any]) -> Parameter:
        resolved = self.resolver.resolve_parameter_schema(param) if self.resolver else {}

        param_type = param.get('type', '')
        if not param_type and resolved:
            param_type = resolved.get('type', 'string')
        if not param_type:
            param_type = 'string'

        return Parameter(
            name=param.get('name', ''),
            in_location=param.get('in', 'query'),
            type=param_type,
            required=param.get('required', False),
            default=param.get('default', resolved.get('default')),
            enum=param.get('enum', resolved.get('enum', [])),
            format=param.get('format', resolved.get('format')),
            pattern=param.get('pattern', resolved.get('pattern')),
            minimum=param.get('minimum', resolved.get('minimum')),
            maximum=param.get('maximum', resolved.get('maximum')),
            min_length=param.get('minLength', resolved.get('minLength')),
            max_length=param.get('maxLength', resolved.get('maxLength')),
            schema=resolved if resolved else param.get('schema', {}),
            description=param.get('description', resolved.get('description'))
        )

    def _extract_endpoints(self):
        paths = self.spec.get('paths', {})

        for path, path_item in paths.items():
            common_params = path_item.get('parameters', [])

            http_methods = ['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'trace']

            for method in http_methods:
                if method not in path_item:
                    continue

                operation = path_item[method]

                parameters = []

                for param in common_params:
                    parameters.append(self._resolve_parameter(param))

                for param in operation.get('parameters', []):
                    parameters.append(self._resolve_parameter(param))

                request_body = None
                if 'requestBody' in operation:
                    request_body = RequestBody.from_dict(operation['requestBody'], self.resolver)

                endpoint = Endpoint(
                    path=path,
                    method=method,
                    summary=operation.get('summary', ''),
                    description=operation.get('description', ''),
                    parameters=parameters,
                    request_body=request_body,
                    responses=operation.get('responses', {}),
                    tags=operation.get('tags', []),
                    operation_id=operation.get('operationId', ''),
                    security=operation.get('security', [])
                )

                self.endpoints.append(endpoint)

    def get_security_schemes(self) -> Dict[str, Any]:
        return self.spec.get('components', {}).get('securitySchemes', {})

    def get_info(self) -> Dict[str, Any]:
        return self.spec.get('info', {})

    def get_resolver(self) -> Optional[SchemaResolver]:
        return self.resolver
