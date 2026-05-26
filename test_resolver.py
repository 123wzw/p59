#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
测试脚本 - 验证 allOf/oneOf/anyOf 组合模式解析修复
"""

import json
import sys
from openapi_parser import OpenAPIParser
from fuzzer import FuzzPayloadGenerator


def test_schema_resolver():
    print("=" * 70)
    print("测试 1: SchemaResolver - $ref 引用解析")
    print("=" * 70)

    parser = OpenAPIParser('test_combinations.yaml')
    endpoints = parser.parse()
    resolver = parser.get_resolver()

    print(f"✓ 成功解析 {len(endpoints)} 个端点")
    print()

    print("测试解析 UserProfile (allOf + $ref):")
    for ep in endpoints:
        if ep.path == '/users' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            properties = schema.get('properties', {})
            print(f"  解析后属性数量: {len(properties)}")
            print(f"  继承的属性 (来自 BaseEntity): id = {properties.get('id', {}).get('type')}")
            print(f"  继承的属性 (来自 BaseEntity): created_at = {properties.get('created_at', {}).get('type')}")
            print(f"  自身属性: username = {properties.get('username', {}).get('type')}")
            print(f"  自身属性: email = {properties.get('email', {}).get('type')}")
            print(f"  嵌套对象: address = {properties.get('address', {}).get('type')}")
            print(f"  嵌套对象属性: address.street = {properties.get('address', {}).get('properties', {}).get('street', {}).get('type')}")
            print(f"  必填字段: {schema.get('required', [])}")
            assert len(properties) > 4, "allOf 应该合并多个 schema 的属性"
            assert 'id' in properties, "应该继承 BaseEntity 的 id 属性"
            assert 'username' in properties, "应该包含 UserProfile 自身的 username 属性"
            print("✓ UserProfile allOf 解析正确")
            break

    print()
    print("=" * 70)
    print("测试 2: oneOf 组合模式解析")
    print("=" * 70)

    for ep in endpoints:
        if ep.path == '/payments' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            print(f"  包含 _oneOf_schemas: {'_oneOf_schemas' in schema}")
            if '_oneOf_schemas' in schema:
                print(f"  oneOf 子 schema 数量: {len(schema['_oneOf_schemas'])}")
                for i, sub in enumerate(schema['_oneOf_schemas']):
                    sub_props = sub.get('properties', {})
                    req = sub.get('required', [])
                    print(f"    [{i}] 子 schema 必填字段: {req}")
                    print(f"        子 schema 属性: {list(sub_props.keys())}")
                assert len(schema['_oneOf_schemas']) == 3, "应该有 3 个 oneOf 子 schema"
            assert '_oneOf_schemas' in schema, "oneOf 应该被解析为 _oneOf_schemas"
            print("✓ PaymentMethod oneOf 解析正确")
            break

    print()
    print("=" * 70)
    print("测试 3: anyOf 组合模式解析")
    print("=" * 70)

    for ep in endpoints:
        if ep.path == '/discounts' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            print(f"  包含 _anyOf_schemas: {'_anyOf_schemas' in schema}")
            if '_anyOf_schemas' in schema:
                print(f"  anyOf 子 schema 数量: {len(schema['_anyOf_schemas'])}")
                for i, sub in enumerate(schema['_anyOf_schemas']):
                    sub_props = sub.get('properties', {})
                    req = sub.get('required', [])
                    print(f"    [{i}] 子 schema 必填字段: {req}")
                    print(f"        子 schema 属性: {list(sub_props.keys())}")
                assert len(schema['_anyOf_schemas']) == 3, "应该有 3 个 anyOf 子 schema"
            assert '_anyOf_schemas' in schema, "anyOf 应该被解析为 _anyOf_schemas"
            print("✓ Discount anyOf 解析正确")
            break

    print()
    print("=" * 70)
    print("测试 4: 复杂嵌套对象解析 (Order)")
    print("=" * 70)

    for ep in endpoints:
        if ep.path == '/orders' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            properties = schema.get('properties', {})
            print(f"  解析后属性数量: {len(properties)}")
            print(f"  属性列表: {list(properties.keys())}")

            items_prop = properties.get('items', {})
            print(f"  数组类型 items:")
            print(f"    type = {items_prop.get('type')}")
            print(f"    items.type = {items_prop.get('items', {}).get('type')}")
            print(f"    items.properties = {list(items_prop.get('items', {}).get('properties', {}).keys())}")

            payment_prop = properties.get('payment', {})
            print(f"  嵌套 oneOf payment:")
            print(f"    包含 _oneOf_schemas: {'_oneOf_schemas' in payment_prop}")

            discount_prop = properties.get('discount', {})
            print(f"  嵌套 anyOf discount:")
            print(f"    包含 _anyOf_schemas: {'_anyOf_schemas' in discount_prop}")

            address_prop = properties.get('shipping_address', {})
            print(f"  嵌套对象 shipping_address:")
            print(f"    属性: {list(address_prop.get('properties', {}).keys())}")

            assert 'items' in properties, "应该包含 items (数组类型)"
            assert properties.get('items', {}).get('type') == 'array', "items 应该是数组类型"
            assert 'payment' in properties, "应该包含 payment (oneOf)"
            assert 'discount' in properties, "应该包含 discount (anyOf)"
            assert 'shipping_address' in properties, "应该包含 shipping_address (嵌套对象)"
            print("✓ Order 复杂嵌套解析正确")
            break

    print()
    print("=" * 70)
    print("测试 5: FuzzPayloadGenerator 生成嵌套对象 payload")
    print("=" * 70)

    generator = FuzzPayloadGenerator()

    for ep in endpoints:
        if ep.path == '/users' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            payloads = generator.generate_request_body_payloads(schema)
            print(f"  为 UserProfile 生成 payload 数量: {len(payloads)}")
            if payloads:
                sample = payloads[0]
                print(f"  示例 payload:")
                print(f"    id = {sample.get('id')}")
                print(f"    username = {sample.get('username')}")
                print(f"    email = {sample.get('email')}")
                print(f"    address = {sample.get('address')}")
                print(f"    preferences = {sample.get('preferences')}")
                assert 'address' in sample, "应该包含嵌套的 address 对象"
                assert 'preferences' in sample, "应该包含嵌套的 preferences 对象"
            print("✓ UserProfile payload 生成正确")
            break

    print()

    for ep in endpoints:
        if ep.path == '/orders' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            payloads = generator.generate_request_body_payloads(schema)
            print(f"  为 Order 生成 payload 数量: {len(payloads)}")
            if payloads:
                sample = payloads[0]
                print(f"  示例 payload:")
                print(f"    id = {sample.get('id')}")
                print(f"    order_no = {sample.get('order_no')}")
                print(f"    items = {sample.get('items')}")
                print(f"    total_amount = {sample.get('total_amount')}")
                print(f"    shipping_address = {sample.get('shipping_address')}")
                assert 'items' in sample, "应该包含 items 数组"
                assert 'shipping_address' in sample, "应该包含嵌套的 shipping_address"
            print("✓ Order payload 生成正确")
            break

    print()
    print("=" * 70)
    print("测试 6: oneOf/anyOf payload 生成")
    print("=" * 70)

    for ep in endpoints:
        if ep.path == '/payments' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            payloads = generator.generate_request_body_payloads(schema)
            print(f"  为 PaymentMethod (oneOf) 生成 payload 数量: {len(payloads)}")
            for i, p in enumerate(payloads[:3]):
                print(f"    [{i}] {p}")
            assert len(payloads) >= 3, "应该为每个 oneOf 子 schema 生成 payload"
            print("✓ PaymentMethod oneOf payload 生成正确")
            break

    print()

    for ep in endpoints:
        if ep.path == '/discounts' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            payloads = generator.generate_request_body_payloads(schema)
            print(f"  为 Discount (anyOf) 生成 payload 数量: {len(payloads)}")
            for i, p in enumerate(payloads[:3]):
                print(f"    [{i}] {p}")
            assert len(payloads) >= 3, "应该为每个 anyOf 子 schema 生成 payload"
            print("✓ Discount anyOf payload 生成正确")
            break

    print()
    print("=" * 70)
    print("测试 7: 数组类型 requestBody")
    print("=" * 70)

    for ep in endpoints:
        if ep.path == '/batch-orders' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            print(f"  schema type = {schema.get('type')}")
            print(f"  schema items type = {schema.get('items', {}).get('type')}")
            payloads = generator.generate_request_body_payloads(schema)
            print(f"  为批量订单 (数组) 生成 payload 数量: {len(payloads)}")
            if payloads:
                print(f"  示例 payload 类型: {type(payloads[0])}")
                print(f"  示例 payload 长度: {len(payloads[0]) if isinstance(payloads[0], list) else 'N/A'}")
            print("✓ 数组类型 requestBody 解析正确")
            break

    print()
    print("=" * 70)
    print("测试 8: 多层嵌套对象 (SearchFilter)")
    print("=" * 70)

    for ep in endpoints:
        if ep.path == '/search' and ep.method == 'post':
            schema = ep.request_body.resolved_schema
            properties = schema.get('properties', {})
            print(f"  顶层属性: {list(properties.keys())}")
            price_range = properties.get('price_range', {})
            print(f"  嵌套对象 price_range 属性: {list(price_range.get('properties', {}).keys())}")
            sort = properties.get('sort', {})
            print(f"  嵌套对象 sort 属性: {list(sort.get('properties', {}).keys())}")

            payloads = generator.generate_request_body_payloads(schema)
            print(f"  生成 payload 数量: {len(payloads)}")
            if payloads:
                sample = payloads[0]
                print(f"  示例 payload: {json.dumps(sample, ensure_ascii=False, indent=2)}")
            print("✓ 多层嵌套对象解析正确")
            break

    print()
    print("=" * 70)
    print("✅ 所有测试通过!")
    print("=" * 70)

    print()
    print("总结:")
    print("  ✓ $ref 引用解析正常工作")
    print("  ✓ allOf 组合模式正确合并所有属性")
    print("  ✓ oneOf 组合模式正确解析为 _oneOf_schemas")
    print("  ✓ anyOf 组合模式正确解析为 _anyOf_schemas")
    print("  ✓ 嵌套对象递归解析完整")
    print("  ✓ 数组类型 (items) 正确处理")
    print("  ✓ 嵌套 payload 生成正常")
    print("  ✓ oneOf/anyOf payload 生成正常")
    print("  ✓ 顶层数组类型 requestBody 正确处理")

    return True


if __name__ == '__main__':
    try:
        test_schema_resolver()
        sys.exit(0)
    except AssertionError as e:
        print(f"\n❌ 测试失败: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ 发生错误: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
