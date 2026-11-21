"""同缩进块序列：一条 YAML 语法细节会反转安全结论。

YAML 允许块序列与父键同列：

    servers:
    - url: http://api.example.com/v1

旧实现里 `_child()` 用 `ind <= parent_indent` 一刀切返回 None，后果比
"漏报"更糟 —— 是**反向结论**：

  1. `schemes: - http` 被读成空列表，loader 随即补上默认的 `https`，
     于是明文 HTTP 的 API 不报 insecure；
  2. 同缩进的 `-` 行会让 `parse_map` 的主循环直接 `break`，其后的
     `paths` 整段消失，报告里表现为 "0 operations"。

也就是说：同一份 spec，多缩进两格是 CRITICAL，按官方示例写却是
"2 high · risk 24/100"。这里把两条都钉死。
"""

from __future__ import annotations

from specvet.analyze import scan_text
from specvet.yamlscan import L, loads

SAME_INDENT = """\
openapi: 3.0.0
info:
  title: Insecure API
  version: 1.0.0
servers:
- url: http://api.example.com/v1
paths:
  /login:
    post:
      responses:
        '200':
          description: ok
"""

DEEP_INDENT = """\
openapi: 3.0.0
info:
  title: Insecure API
  version: 1.0.0
servers:
  - url: http://api.example.com/v1
paths:
  /login:
    post:
      responses:
        '200':
          description: ok
"""


def test_same_indent_sequence_is_parsed():
    doc = loads(SAME_INDENT)
    assert isinstance(doc["servers"], L)
    assert doc["servers"][0]["url"] == "http://api.example.com/v1"
    # 行号必须指向 `- url:` 那一行
    assert doc["servers"].ilines[0] == 6


def test_paths_survive_a_same_indent_sequence():
    """`-` 行不能截断 parse_map，否则 paths 整段消失。"""
    doc = loads(SAME_INDENT)
    assert "paths" in doc, "同缩进序列之后的兄弟键被吞掉了"
    assert "/login" in doc["paths"]


def test_sibling_items_are_not_nested():
    doc = loads("items:\n- a\n- b\n")
    assert list(doc["items"]) == ["a", "b"]


def test_plain_http_backend_is_reported():
    """明文 HTTP 必须触发 insecure 结论，不能被默认 https 洗白。"""
    report = scan_text(SAME_INDENT, path="same.yaml")
    rules = {f.rule.id for f in report.findings}
    assert "SPV028" in rules or "SPV007" in rules, (
        f"明文 HTTP 的 servers 未触发 insecure 规则，实际 {sorted(rules)}"
    )


def test_operation_count_matches_indentation():
    same = scan_text(SAME_INDENT, path="same.yaml")
    deep = scan_text(DEEP_INDENT, path="deep.yaml")
    assert same.operation_count == deep.operation_count == 1
    assert sorted(f.rule.id for f in same.findings) == sorted(f.rule.id for f in deep.findings)